"""
Baseline routes Blueprint for DCM PFSense APT Manager.

Extracted from app.py — contains baseline capture, list, compare, and download
endpoints for configuration baselines.

Baseline capture is converted to non-blocking: it submits a task to the
TaskQueue and returns immediately with a task_id.

All routes preserve their original URL paths, HTTP methods, response formats,
and status codes.
"""

from flask import Blueprint, current_app, request, jsonify, Response
import logging

baseline_bp = Blueprint('baseline', __name__)
logger = logging.getLogger(__name__)


@baseline_bp.before_request
def require_auth():
    """Require authentication for all baseline routes."""
    from dcm_pfsense_apt_manager.web.app import users
    from werkzeug.security import check_password_hash

    auth_header = request.authorization
    if auth_header:
        username = auth_header.username
        password = auth_header.password
        if username in users and check_password_hash(users.get(username), password):
            return None  # Auth OK

    response = jsonify({'error': 'Unauthorized access'})
    response.status_code = 401
    response.headers['WWW-Authenticate'] = 'Basic realm="Login Required"'
    return response


def _get_deps():
    """Lazy import to avoid circular imports."""
    from dcm_pfsense_apt_manager.web.app import (
        get_settings, DEFAULT_BASELINE_DIR, DEFAULT_CONFIG_FILE, DEFAULT_LOG_FILE,
    )
    return locals()


# ============================================
# Baseline Capture (non-blocking)
# ============================================

@baseline_bp.route('/api/baseline/capture', methods=['POST'])
def capture_baseline():
    """Capture a new baseline configuration.

    Non-blocking: submits a BASELINE_CAPTURE task to the TaskQueue and returns
    immediately with the task_id and a ``"pending"`` status.
    """
    try:
        from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError

        data = request.get_json(silent=True) or {}
        fw_id = data.get('firewall_id', 'default')

        metadata = {}
        if data.get('label'):
            metadata['label'] = data['label']
        if data.get('comment'):
            metadata['comment'] = data['comment']

        task_queue = current_app.config['task_queue']
        task = task_queue.submit(TaskType.BASELINE_CAPTURE, fw_id, metadata=metadata or None)

        return jsonify({
            'task_id': task.id,
            'status': 'pending',
        })
    except QueueFullError:
        return jsonify({'error': 'queue_full', 'queue_size': current_app.config['task_queue']._max_size}), 429
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Baseline Listing
# ============================================

@baseline_bp.route('/api/baselines', methods=['GET'])
def list_baselines_api():
    """List all available baselines."""
    try:
        deps = _get_deps()
        from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager

        config_manager = ConfigurationManager(str(deps['DEFAULT_BASELINE_DIR']))
        baselines = config_manager.list_baselines()
        return jsonify({
            'success': True,
            'baselines': baselines,
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Baseline Comparison
# ============================================

@baseline_bp.route('/api/diff/baselines', methods=['GET'])
def compare_baselines():
    """Compare two baselines without needing live connection."""
    import difflib
    import re

    baseline1_id = request.args.get('baseline1')
    baseline2_id = request.args.get('baseline2')

    if not baseline1_id or not baseline2_id:
        return jsonify({'success': False, 'error': 'Both baseline1 and baseline2 parameters required'})

    try:
        deps = _get_deps()
        from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager

        config_manager = ConfigurationManager(str(deps['DEFAULT_BASELINE_DIR']))

        baseline1 = config_manager.load_baseline(baseline1_id)
        baseline2 = config_manager.load_baseline(baseline2_id)

        baseline1_xml = baseline1.get('_raw_xml', '')
        baseline2_xml = baseline2.get('_raw_xml', '')

        if not baseline1_xml or not baseline2_xml:
            return jsonify({'success': False, 'error': 'Raw XML not available for comparison'})

        # Normalize function
        def normalize_xml_line(line: str) -> str:
            line = re.sub(r'<time>\d+</time>', '<time>TIMESTAMP</time>', line)
            line = re.sub(r'<updated>\d+</updated>', '<updated>TIMESTAMP</updated>', line)
            line = re.sub(r'<created>\d+</created>', '<created>TIMESTAMP</created>', line)
            line = re.sub(r'<lastmod>\d+</lastmod>', '<lastmod>TIMESTAMP</lastmod>', line)
            return line.strip()

        def process_xml(xml_content):
            lines = []
            in_revision = False
            for line in xml_content.split('\n'):
                line = line.strip()
                if not line:
                    continue
                if '<revision>' in line.lower():
                    in_revision = True
                    continue
                if '</revision>' in line.lower():
                    in_revision = False
                    continue
                if in_revision:
                    continue
                lines.append(normalize_xml_line(line))
            return lines

        lines1 = process_xml(baseline1_xml)
        lines2 = process_xml(baseline2_xml)

        diff = list(difflib.unified_diff(lines1, lines2, fromfile='Baseline 1', tofile='Baseline 2', lineterm=''))
        differ = difflib.Differ()
        detailed_diff = list(differ.compare(lines1, lines2))

        added = [l for l in detailed_diff if l.startswith('+ ')]
        removed = [l for l in detailed_diff if l.startswith('- ')]

        return jsonify({
            'success': True,
            'has_changes': len(added) > 0 or len(removed) > 0,
            'added_count': len(added),
            'removed_count': len(removed),
            'unified_diff': diff,
            'baseline_lines': lines1,
            'current_lines': lines2,
            'changes_summary': {},
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Baseline Download
# ============================================

@baseline_bp.route('/api/baseline/download/<baseline_id>', methods=['GET'])
def download_baseline(baseline_id):
    """Download a baseline configuration file."""
    try:
        deps = _get_deps()
        from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager

        config_manager = ConfigurationManager(str(deps['DEFAULT_BASELINE_DIR']))
        baseline_config = config_manager.load_baseline(baseline_id)

        # Get raw XML if available
        if '_raw_xml' in baseline_config:
            xml_content = baseline_config['_raw_xml']
        else:
            # Convert dict to XML
            import xml.etree.ElementTree as ET

            def dict_to_xml(d, parent):
                for key, value in d.items():
                    if key.startswith('_'):
                        continue
                    child = ET.SubElement(parent, key)
                    if isinstance(value, dict):
                        dict_to_xml(value, child)
                    elif isinstance(value, list):
                        for item in value:
                            if isinstance(item, dict):
                                item_elem = ET.SubElement(parent, key)
                                dict_to_xml(item, item_elem)
                            else:
                                ET.SubElement(parent, key).text = str(item)
                    else:
                        child.text = str(value) if value is not None else ''

            root = ET.Element('pfsense')
            dict_to_xml(baseline_config, root)
            xml_content = ET.tostring(root, encoding='unicode')

        # Return as downloadable file
        return Response(
            xml_content,
            mimetype='application/xml',
            headers={
                'Content-Disposition': f'attachment; filename=pfsense-baseline-{baseline_id[:16]}.xml'
            },
        )

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
