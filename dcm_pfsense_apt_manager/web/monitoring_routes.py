"""
Monitoring routes Blueprint for DCM PFSense APT Manager.

Extracted from app.py — contains start/stop monitoring, toggle enforcement,
and reconnect endpoints.

Monitoring start and stop are converted to non-blocking: they submit tasks to
the TaskQueue and return immediately with a task_id.

All routes preserve their original URL paths, HTTP methods, response formats,
and status codes.
"""

from flask import Blueprint, current_app, request, jsonify
import logging

monitoring_bp = Blueprint('monitoring', __name__)
logger = logging.getLogger(__name__)


@monitoring_bp.before_request
def require_auth():
    """Require authentication for all monitoring routes."""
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
        get_settings, get_monitoring_engine,
        DEFAULT_CONFIG_FILE, DEFAULT_BASELINE_DIR, DEFAULT_LOG_FILE,
        monitoring_engine,
    )
    return locals()


# ============================================
# Start Monitoring (non-blocking)
# ============================================

@monitoring_bp.route('/api/monitoring/start', methods=['POST'])
def start_monitoring():
    """Start monitoring (configuration scanning).

    Non-blocking: submits a MONITORING_START task to the TaskQueue and returns
    immediately with the task_id and a ``"pending"`` status.
    """
    try:
        from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError

        data = request.get_json(silent=True) or {}
        fw_id = data.get('firewall_id', 'default')

        task_queue = current_app.config['task_queue']
        task = task_queue.submit(TaskType.MONITORING_START, fw_id)

        return jsonify({
            'task_id': task.id,
            'status': 'pending',
        })
    except QueueFullError:
        return jsonify({'error': 'queue_full', 'queue_size': current_app.config['task_queue']._max_size}), 429
    except Exception as e:
        logger.error(f"ERROR in start_monitoring: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Stop Monitoring (non-blocking)
# ============================================

@monitoring_bp.route('/api/monitoring/stop', methods=['POST'])
def stop_monitoring():
    """Stop monitoring.

    Non-blocking: submits a MONITORING_STOP task to the TaskQueue and returns
    immediately with the task_id and a ``"pending"`` status.

    CRITICAL RULE: If monitoring is disabled, enforcement MUST also be disabled.
    The TaskExecutor worker handles this rule when executing the stop task.
    """
    try:
        from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError

        data = request.get_json(silent=True) or {}
        fw_id = data.get('firewall_id', 'default')

        task_queue = current_app.config['task_queue']
        task = task_queue.submit(TaskType.MONITORING_STOP, fw_id)

        return jsonify({
            'task_id': task.id,
            'status': 'pending',
        })
    except QueueFullError:
        return jsonify({'error': 'queue_full', 'queue_size': current_app.config['task_queue']._max_size}), 429
    except Exception as e:
        logger.error(f"ERROR in stop_monitoring: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Toggle Enforcement (synchronous — lightweight settings update)
# ============================================

@monitoring_bp.route('/api/settings/enforcement', methods=['POST'])
def toggle_enforcement():
    """Toggle enforcement mode on/off.

    CRITICAL RULE: Enforcement requires monitoring to be enabled.
    If monitoring is disabled, enforcement MUST be disabled.
    """
    try:
        from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager

        deps = _get_deps()
        data = request.get_json()
        enabled = data.get('enabled', False)

        settings_manager = SettingsManager(str(deps['DEFAULT_CONFIG_FILE']))
        current_settings = settings_manager.load_settings()

        # CRITICAL RULE: Enforcement requires monitoring
        if enabled and not current_settings.config_monitoring_enabled:
            logger.warning("Cannot enable enforcement - monitoring is disabled")
            return jsonify({
                'success': False,
                'error': 'Enforcement requires monitoring to be enabled. Please enable monitoring first.',
                'enforcement_enabled': False,
            }), 400

        # Set enforcement
        settings_manager.set('enforcement_enabled', enabled)
        logger.info(f"Enforcement set to: {enabled}")

        return jsonify({'success': True, 'enforcement_enabled': enabled})
    except Exception as e:
        logger.error(f"Error toggling enforcement: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Reconnect Agent (synchronous — needs immediate feedback)
# ============================================

@monitoring_bp.route('/api/reconnect', methods=['POST'])
def reconnect_agent():
    """Reconnect to PFSense by recreating the client with fresh session."""
    try:
        import dcm_pfsense_apt_manager.web.app as app_module
        from dcm_pfsense_apt_manager.core.pfsense_client import PFSenseClient
        from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager
        from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger
        from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine

        deps = _get_deps()
        settings = deps['get_settings']()

        app_module._engine_last_failure_time = 0  # Reset cooldown for reconnect

        # Stop existing monitoring if running
        if app_module.monitoring_engine:
            was_running = app_module.monitoring_engine.is_running()
            try:
                app_module.monitoring_engine.stop_monitoring()
            except Exception:
                pass
        else:
            was_running = False

        # Create new PFSense client with fresh session
        pfsense_client = PFSenseClient(
            settings.pfsense_host,
            settings.pfsense_username,
            settings.pfsense_password,
        )

        # Test the connection
        pfsense_client.test_connection()

        # Create new monitoring engine
        config_manager = ConfigurationManager(str(deps['DEFAULT_BASELINE_DIR']))
        change_logger = ChangeLogger(str(deps['DEFAULT_LOG_FILE']))

        app_module.monitoring_engine = MonitoringEngine(
            pfsense_client,
            config_manager,
            settings,
            change_logger,
        )

        # Attach task queue so automatic operations are logged
        tq = current_app.config.get('task_queue')
        if tq:
            app_module.monitoring_engine.set_task_queue(tq, 'default')

        # Restart monitoring if it was running
        if was_running:
            app_module.monitoring_engine.start_monitoring()

        return jsonify({
            'success': True,
            'message': 'Successfully reconnected to PFSense',
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
