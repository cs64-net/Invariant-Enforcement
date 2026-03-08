"""
Firewall-scoped routes for multi-firewall support.

All routes are prefixed with /fw/<fw_id>/ and operate on a specific firewall.
This blueprint mirrors the existing routes in app.py but scoped to a firewall.
"""

from flask import Blueprint, render_template, request, jsonify, redirect, url_for, flash, Response, current_app
from pathlib import Path
import os
import logging
import time
import threading

fw_bp = Blueprint('fw', __name__, url_prefix='/fw/<fw_id>')

logger = logging.getLogger(__name__)


@fw_bp.before_request
def require_auth():
    """Require session authentication for all firewall-scoped routes."""
    from flask import session, redirect, url_for
    if not session.get('user_id'):
        if request.path.startswith('/api/') or request.is_json:
            return jsonify({'error': 'Unauthorized access'}), 401
        return redirect(url_for('auth.login'))


def _get_app_deps():
    """Lazy import to avoid circular imports."""
    from dcm_pfsense_apt_manager.web.app import (
        auth, firewall_registry, get_fw_settings, get_fw_engine, reset_fw_engine,
        _fw_engines, _fw_engines_lock, _fw_engine_failures, _ENGINE_RETRY_COOLDOWN,
        get_settings
    )
    from dcm_pfsense_apt_manager.core.pfsense_client import PFSenseClient, PFSenseConnectionError
    from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager
    from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger
    from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager, Settings
    from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine
    return locals()


# ============================================
# Settings Page (firewall-scoped)
# ============================================

@fw_bp.route('/settings', methods=['GET', 'POST'])
def fw_settings_page(fw_id):
    deps = _get_app_deps()
    auth = deps['auth']
    firewall_registry = deps['firewall_registry']
    get_fw_settings = deps['get_fw_settings']
    get_fw_engine = deps['get_fw_engine']
    SettingsManager = deps['SettingsManager']

    if request.method == 'POST':
        try:
            config_file = firewall_registry.get_config_file(fw_id)
            settings_manager = SettingsManager(str(config_file))
            settings = settings_manager.load_settings()

            # Same logic as the original settings_page POST handler
            if 'scan_frequency_seconds' in request.form:
                settings.scan_frequency_seconds = int(request.form.get('scan_frequency_seconds', 60))
            if 'enforcement_frequency_seconds' in request.form:
                settings.enforcement_frequency_seconds = int(request.form.get('enforcement_frequency_seconds', 300))
            if 'enforcement_method' in request.form:
                settings.enforcement_method = request.form.get('enforcement_method', 'ssh')
            if 'ssh_username' in request.form:
                settings.ssh_username = request.form.get('ssh_username', '').strip()
            if 'ssh_password' in request.form and request.form.get('ssh_password'):
                settings.ssh_password = request.form.get('ssh_password')
            if 'ssh_port' in request.form:
                settings.ssh_port = int(request.form.get('ssh_port', 22))
            if 'api_warning_acknowledged' in request.form:
                settings.api_warning_acknowledged = request.form.get('api_warning_acknowledged') == 'on'
            if 'ssh_auth_method' in request.form:
                settings.ssh_auth_method = request.form.get('ssh_auth_method', 'password')
            if 'ssh_private_key' in request.form and request.form.get('ssh_private_key'):
                settings.ssh_private_key = request.form.get('ssh_private_key')
            settings.ssh_sudo_enabled = request.form.get('ssh_sudo_enabled') == 'on'
            ssh_keep_alive_was = settings.ssh_keep_alive
            settings.ssh_keep_alive = request.form.get('ssh_keep_alive') == 'on'
            settings.ssh_legacy_reload = request.form.get('ssh_legacy_reload') == 'on'

            from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient
            PFSenseSSHClient.clear_cooldown()

            if request.form.get('tab') == 'syslog':
                settings.syslog_enabled = request.form.get('syslog_enabled') == 'on'
            if 'syslog_host' in request.form:
                settings.syslog_host = request.form.get('syslog_host', '').strip()
            if 'syslog_port' in request.form:
                settings.syslog_port = int(request.form.get('syslog_port', 514))
            if 'syslog_level' in request.form:
                settings.syslog_level = request.form.get('syslog_level', 'info')

            if request.form.get('tab') == 'sound':
                settings.sound_enabled = request.form.get('sound_enabled') == 'on'

            if 'session_monitor_enabled' in request.form:
                settings.session_monitor_enabled = request.form.get('session_monitor_enabled') == 'on'
            if 'session_monitor_frequency' in request.form:
                settings.session_monitor_frequency = int(request.form.get('session_monitor_frequency', 60))
            if 'session_monitor_exclude_ip' in request.form:
                settings.session_monitor_exclude_ip = request.form.get('session_monitor_exclude_ip', '').strip()
            if 'session_monitor_sound' in request.form:
                settings.session_monitor_sound = request.form.get('session_monitor_sound') == 'on'
            if 'session_monitor_notifications' in request.form:
                settings.session_monitor_notifications = request.form.get('session_monitor_notifications') == 'on'
            if 'session_enforce_ssh' in request.form:
                settings.session_enforce_ssh = request.form.get('session_enforce_ssh') == 'on'
            if 'session_enforce_web' in request.form:
                settings.session_enforce_web = request.form.get('session_enforce_web') == 'on'
            if 'session_full_lockdown' in request.form:
                settings.session_full_lockdown = request.form.get('session_full_lockdown') == 'on'
            if 'trusted_ips' in request.form:
                settings.trusted_ips = request.form.get('trusted_ips', '').strip()

            # The enforcement checkbox + frequency live in the same <form>.
            # Browsers don't send unchecked checkboxes, so we use the
            # always-present frequency field to detect this form submission.
            if 'enforcement_frequency_seconds' in request.form:
                enforcement_was_enabled = settings.enforcement_enabled
                settings.enforcement_enabled = request.form.get('enforcement_enabled') == 'on'
                if not enforcement_was_enabled and settings.enforcement_enabled:
                    settings.config_monitoring_enabled = True

            settings_manager.save_settings(settings)

            # Sync in-memory engine settings so changes take effect
            # immediately (same as the dashboard API toggle does).
            from dcm_pfsense_apt_manager.web.app import _fw_engines
            engine = _fw_engines.get(fw_id)
            if engine is not None:
                engine.settings = settings_manager.load_settings()

            # Manage persistent SSH session lifecycle when ssh_keep_alive changes
            if settings.ssh_keep_alive != ssh_keep_alive_was:
                try:
                    from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager
                    from flask import session as flask_session
                    # Get or create the session manager singleton
                    from dcm_pfsense_apt_manager.web.terminal_routes import _get_session_manager
                    mgr = _get_session_manager()
                    user_id = flask_session.get('user_id', 'system')
                    if settings.ssh_keep_alive:
                        # Turned ON — create persistent session
                        mgr.ensure_persistent_session(fw_id, user_id)
                        logger.info("Persistent SSH session created for fw=%s (ssh_keep_alive enabled)", fw_id)
                    else:
                        # Turned OFF — destroy persistent session
                        persistent = mgr.get_persistent_session(fw_id)
                        if persistent is not None:
                            mgr.destroy_session(persistent.session_id)
                            logger.info("Persistent SSH session destroyed for fw=%s (ssh_keep_alive disabled)", fw_id)
                except Exception as e:
                    logger.warning("Failed to manage persistent SSH session for fw=%s: %s", fw_id, e)

            flash('Settings updated successfully!', 'success')
            return redirect(url_for('fw.fw_settings_page', fw_id=fw_id))

        except Exception as e:
            logger.error(f"Error updating settings: {e}", exc_info=True)
            flash(f'Error updating settings: {str(e)}', 'danger')

    # GET request
    settings = None
    try:
        settings = get_fw_settings(fw_id)
    except Exception as e:
        flash(f'Error loading settings: {str(e)}', 'danger')
        return render_template('settings.html', settings=None, status=None)

    status = None
    try:
        # Only check existing engine — don't create one here.
        # Creating an engine on page load caches failures that block start_monitoring.
        from dcm_pfsense_apt_manager.web.app import _fw_engines
        engine = _fw_engines.get(fw_id)
        if engine is not None:
            status = engine.get_status()
        else:
            # No engine yet — provide a minimal status so the UI shows start/stop buttons
            class _MinStatus:
                running = False
            status = _MinStatus()
    except Exception as e:
        logger.warning(f"Could not get status for firewall {fw_id}: {e}")

    return render_template('settings.html', settings=settings, status=status)


@fw_bp.route('/settings/connection', methods=['POST'])
def fw_update_pfsense_connection(fw_id):
    """Update PFSense connection settings for a specific firewall."""
    deps = _get_app_deps()
    firewall_registry = deps['firewall_registry']
    SettingsManager = deps['SettingsManager']

    try:
        config_file = firewall_registry.get_config_file(fw_id)
        settings_manager = SettingsManager(str(config_file))
        settings = settings_manager.load_settings()

        new_host = request.form.get('pfsense_host', '').strip()
        new_username = request.form.get('pfsense_username', '').strip()
        new_password = request.form.get('pfsense_password', '')

        if new_host:
            settings.pfsense_host = new_host
        if new_username:
            settings.pfsense_username = new_username
        if new_password:
            settings.pfsense_password = new_password

        settings_manager.save_settings(settings)

        # Update the registry host too
        firewall_registry.update_firewall(fw_id, host=new_host or settings.pfsense_host)

        # Reset engine to use new settings
        from dcm_pfsense_apt_manager.web.app import reset_fw_engine, _fw_engine_failures
        reset_fw_engine(fw_id)
        _fw_engine_failures.pop(fw_id, None)

        flash('PFSense connection settings updated successfully!', 'success')
        return redirect(url_for('fw.fw_settings_page', fw_id=fw_id))

    except Exception as e:
        flash(f'Error updating connection settings: {str(e)}', 'danger')
        return redirect(url_for('fw.fw_settings_page', fw_id=fw_id))


# ============================================
# Firewall-scoped API routes
# ============================================

@fw_bp.route('/api/test-pfsense', methods=['POST'])
def fw_test_pfsense(fw_id):
    deps = _get_app_deps()
    PFSenseClient = deps['PFSenseClient']
    get_fw_settings = deps['get_fw_settings']
    try:
        settings = get_fw_settings(fw_id)
        host = request.json.get('host', settings.pfsense_host).strip()
        username = request.json.get('username', settings.pfsense_username).strip()
        password = request.json.get('password', '')
        if not password:
            password = settings.pfsense_password
        client = PFSenseClient(host, username, password)
        client.test_connection()
        return jsonify({'success': True, 'message': 'PFSense connection successful!'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 200


@fw_bp.route('/api/scan', methods=['POST'])
def fw_trigger_scan(fw_id):
    """Trigger a manual scan for a specific firewall (non-blocking).

    Submits a SCAN task to the TaskQueue and returns immediately with
    {task_id, status: "pending"}.  The frontend polls /api/tasks/<task_id>
    for the result.
    """
    from flask import current_app
    from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError
    try:
        task_queue = current_app.config['task_queue']
        task = task_queue.submit(TaskType.SCAN, fw_id)
        return jsonify({
            'task_id': task.id,
            'status': task.status.value,
        })
    except QueueFullError:
        return jsonify({'success': False, 'error': 'Task queue is full. Please try again later.'}), 429
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/enforce', methods=['POST'])
def fw_trigger_enforcement(fw_id):
    """Trigger manual enforcement for a specific firewall (non-blocking).

    Submits an ENFORCEMENT task to the TaskQueue and returns immediately with
    {task_id, status: "pending"}.  The frontend polls /api/tasks/<task_id>
    for the result.
    """
    from flask import current_app
    from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError
    try:
        task_queue = current_app.config['task_queue']
        task = task_queue.submit(TaskType.ENFORCEMENT, fw_id)
        return jsonify({
            'task_id': task.id,
            'status': task.status.value,
        })
    except QueueFullError:
        return jsonify({'success': False, 'error': 'Task queue is full. Please try again later.'}), 429
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'console_output': [f'✗ ERROR: {str(e)}']}), 500


@fw_bp.route('/api/status', methods=['GET'])
def fw_get_status(fw_id):
    deps = _get_app_deps()
    get_fw_settings = deps['get_fw_settings']
    get_fw_engine = deps['get_fw_engine']
    _fw_engines = deps['_fw_engines']
    try:
        settings = get_fw_settings(fw_id)

        # Only return engine status if engine already exists — do NOT create one.
        # Creating an engine here causes failure caching that blocks start_monitoring.
        engine = _fw_engines.get(fw_id)
        if engine is not None:
            status = engine.get_status()
        else:
            # No engine yet — return a minimal status
            status = {
                'running': False,
                'scans': 0,
                'changes_detected': 0,
                'enforcements': 0,
                'last_scan': None,
                'uptime': 0,
            }

        status['enforcement_enabled'] = settings.enforcement_enabled
        status['config_monitoring_enabled'] = settings.config_monitoring_enabled
        status['session_monitor_enabled'] = getattr(settings, 'session_monitor_enabled', False)
        if settings.config_monitoring_enabled and status.get('running'):
            status['can_enable_enforcement'] = True
            status['enforcement_disabled_reason'] = None
        else:
            status['can_enable_enforcement'] = False
            status['enforcement_disabled_reason'] = 'Monitoring must be running first'
        return jsonify(status)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@fw_bp.route('/api/baseline/capture', methods=['POST'])
def fw_capture_baseline(fw_id):
    """Capture a new baseline for a specific firewall (non-blocking).

    Submits a BASELINE_CAPTURE task to the TaskQueue and returns immediately
    with {task_id, status: "pending"}.  The frontend polls /api/tasks/<task_id>
    for the result.
    """
    from flask import current_app
    from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError
    try:
        data = request.get_json(silent=True) or {}
        metadata = {}
        if data.get('label'):
            metadata['label'] = data['label']
        if data.get('comment'):
            metadata['comment'] = data['comment']

        task_queue = current_app.config['task_queue']
        task = task_queue.submit(TaskType.BASELINE_CAPTURE, fw_id, metadata=metadata or None)
        return jsonify({
            'task_id': task.id,
            'status': task.status.value,
        })
    except QueueFullError:
        return jsonify({'success': False, 'error': 'Task queue is full. Please try again later.'}), 429
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/baselines', methods=['GET'])
def fw_list_baselines(fw_id):
    deps = _get_app_deps()
    ConfigurationManager = deps['ConfigurationManager']
    firewall_registry = deps['firewall_registry']
    try:
        config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
        baselines = config_manager.list_baselines()
        return jsonify({'success': True, 'baselines': baselines})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/monitoring/start', methods=['POST'])
def fw_start_monitoring(fw_id):
    """Start monitoring for a specific firewall.

    Replicates the dashboard's start_monitoring logic:
    destroy old engine, create fresh, start it. No cooldown checks.
    """
    deps = _get_app_deps()
    SettingsManager = deps['SettingsManager']
    firewall_registry = deps['firewall_registry']
    PFSenseClient = deps['PFSenseClient']
    ConfigurationManager = deps['ConfigurationManager']
    ChangeLogger = deps['ChangeLogger']
    MonitoringEngine = deps['MonitoringEngine']
    from dcm_pfsense_apt_manager.web.app import (
        _fw_engines, _fw_engines_lock, _fw_engine_failures, get_fw_settings
    )
    from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient

    try:
        # Step 1: Destroy old engine if it exists
        with _fw_engines_lock:
            old_engine = _fw_engines.pop(fw_id, None)
            _fw_engine_failures.pop(fw_id, None)
        if old_engine:
            try:
                old_engine.stop_monitoring()
            except:
                pass

        # Step 2: Clear all cooldowns
        PFSenseSSHClient.clear_cooldown()

        # Step 3: Enable config monitoring in settings
        config_file = firewall_registry.get_config_file(fw_id)
        settings_manager = SettingsManager(str(config_file))
        settings_manager.set('config_monitoring_enabled', True)

        # Step 4: Create fresh engine directly (bypass get_fw_engine cooldown)
        settings = get_fw_settings(fw_id)
        pfsense_client = PFSenseClient(
            settings.pfsense_host,
            settings.pfsense_username,
            settings.pfsense_password
        )
        config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
        change_logger = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))
        engine = MonitoringEngine(pfsense_client, config_manager, settings, change_logger)

        # Attach task queue so automatic scans/enforcement are logged
        from flask import current_app
        tq = current_app.config.get('task_queue')
        if tq:
            engine.set_task_queue(tq, fw_id)

        # Attach Flask app so engine can emit SocketIO events
        engine.set_app(current_app._get_current_object())

        # Step 5: Store and start
        with _fw_engines_lock:
            _fw_engines[fw_id] = engine
            _fw_engine_failures.pop(fw_id, None)
        engine.start_monitoring()

        return jsonify({'success': True, 'message': 'Monitoring started', 'running': True})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/monitoring/stop', methods=['POST'])
def fw_stop_monitoring(fw_id):
    deps = _get_app_deps()
    SettingsManager = deps['SettingsManager']
    firewall_registry = deps['firewall_registry']
    from dcm_pfsense_apt_manager.web.app import reset_fw_engine
    try:
        config_file = firewall_registry.get_config_file(fw_id)
        settings_manager = SettingsManager(str(config_file))
        current_settings = settings_manager.load_settings()
        enforcement_was_enabled = current_settings.enforcement_enabled
        settings_manager.set('config_monitoring_enabled', False)
        if enforcement_was_enabled:
            settings_manager.set('enforcement_enabled', False)
        reset_fw_engine(fw_id)
        return jsonify({
            'success': True,
            'message': 'Monitoring stopped',
            'enforcement_disabled': enforcement_was_enabled
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/settings/enforcement', methods=['POST'])
def fw_toggle_enforcement(fw_id):
    deps = _get_app_deps()
    SettingsManager = deps['SettingsManager']
    firewall_registry = deps['firewall_registry']
    try:
        data = request.get_json()
        enabled = data.get('enabled', False)
        config_file = firewall_registry.get_config_file(fw_id)
        settings_manager = SettingsManager(str(config_file))
        current_settings = settings_manager.load_settings()
        if enabled and not current_settings.config_monitoring_enabled:
            return jsonify({
                'success': False,
                'error': 'Enforcement requires monitoring to be enabled.',
                'enforcement_enabled': False
            }), 400
        settings_manager.set('enforcement_enabled', enabled)
        return jsonify({'success': True, 'enforcement_enabled': enabled})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/settings/health-check', methods=['POST'])
def fw_update_health_check_settings(fw_id):
    """Update health check interval and cooldown settings for a firewall."""
    deps = _get_app_deps()
    SettingsManager = deps['SettingsManager']
    firewall_registry = deps['firewall_registry']
    try:
        data = request.get_json(silent=True) or {}
        errors = []

        interval = data.get('health_check_interval')
        cooldown = data.get('health_check_ssh_cooldown')

        if interval is not None:
            try:
                interval = int(interval)
                if not (10 <= interval <= 600):
                    errors.append('health_check_interval must be between 10 and 600')
            except (ValueError, TypeError):
                errors.append('health_check_interval must be an integer')

        if cooldown is not None:
            try:
                cooldown = int(cooldown)
                if not (10 <= cooldown <= 600):
                    errors.append('health_check_ssh_cooldown must be between 10 and 600')
            except (ValueError, TypeError):
                errors.append('health_check_ssh_cooldown must be an integer')

        if errors:
            return jsonify({'success': False, 'error': '; '.join(errors)}), 400

        config_file = firewall_registry.get_config_file(fw_id)
        settings_manager = SettingsManager(str(config_file))
        settings = settings_manager.load_settings()

        if interval is not None:
            settings.health_check_interval = interval
        if cooldown is not None:
            settings.health_check_ssh_cooldown = cooldown

        settings_manager.save_settings(settings)
        return jsonify({
            'success': True,
            'health_check_interval': settings.health_check_interval,
            'health_check_ssh_cooldown': settings.health_check_ssh_cooldown,
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/reconnect', methods=['POST'])
def fw_reconnect(fw_id):
    deps = _get_app_deps()
    PFSenseClient = deps['PFSenseClient']
    ConfigurationManager = deps['ConfigurationManager']
    ChangeLogger = deps['ChangeLogger']
    MonitoringEngine = deps['MonitoringEngine']
    firewall_registry = deps['firewall_registry']
    get_fw_settings = deps['get_fw_settings']
    from dcm_pfsense_apt_manager.web.app import _fw_engines, _fw_engines_lock, _fw_engine_failures
    try:
        _fw_engine_failures.pop(fw_id, None)
        settings = get_fw_settings(fw_id)
        was_running = False
        with _fw_engines_lock:
            old_engine = _fw_engines.pop(fw_id, None)
            if old_engine:
                was_running = old_engine.is_running()
                try:
                    old_engine.stop_monitoring()
                except:
                    pass
        pfsense_client = PFSenseClient(settings.pfsense_host, settings.pfsense_username, settings.pfsense_password)
        pfsense_client.test_connection()
        config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
        change_logger = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))
        engine = MonitoringEngine(pfsense_client, config_manager, settings, change_logger)
        engine.set_app(current_app._get_current_object())
        with _fw_engines_lock:
            _fw_engines[fw_id] = engine
        if was_running:
            engine.start_monitoring()
        return jsonify({'success': True, 'message': 'Successfully reconnected to PFSense'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/recent-activity', methods=['GET'])
def fw_recent_activity(fw_id):
    deps = _get_app_deps()
    ChangeLogger = deps['ChangeLogger']
    firewall_registry = deps['firewall_registry']
    get_fw_engine = deps['get_fw_engine']
    try:
        change_logger = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))
        recent_logs = change_logger.get_logs()[-10:]
        from flask import render_template_string
        has_new_change = False
        if len(recent_logs) >= 2:
            change_logs = [log for log in recent_logs if log.event_type == 'change_detected']
            if len(change_logs) >= 2:
                latest = change_logs[-1]
                previous = change_logs[-2]
                if latest.details.get('has_changes') and not previous.details.get('has_changes'):
                    has_new_change = True
            elif len(change_logs) == 1:
                if change_logs[0].details.get('has_changes'):
                    has_new_change = True

        # Render the activity HTML (same template as the original)
        activity_html = render_template_string('''
            {% if recent_logs %}
                <div class="accordion accordion-flush" id="activityAccordion">
                    {% for log in recent_logs[-5:]|reverse %}
                        <div class="accordion-item bg-transparent border-secondary">
                            <h2 class="accordion-header">
                                <button class="accordion-button collapsed bg-transparent text-white py-2" type="button" data-bs-toggle="collapse" data-bs-target="#activity{{ loop.index }}">
                                    <div class="d-flex w-100 justify-content-between align-items-center me-3">
                                        <span>
                                            {% if log.event_type == 'change_detected' %}
                                                {% if log.details.has_changes %}
                                                    <i class="bi bi-exclamation-triangle text-warning me-2"></i>
                                                    <span class="badge bg-warning text-dark me-2">DRIFT</span>
                                                    Config Drift Detected
                                                {% else %}
                                                    <i class="bi bi-check-circle text-success me-2"></i>
                                                    <span class="badge bg-success me-2">OK</span>
                                                    No Changes
                                                {% endif %}
                                            {% elif log.event_type == 'enforcement' %}
                                                <i class="bi bi-shield-check text-info me-2"></i>
                                                <span class="badge bg-info me-2">ENFORCE</span>
                                                Baseline Enforced
                                            {% elif log.event_type == 'error' %}
                                                <i class="bi bi-x-circle text-danger me-2"></i>
                                                <span class="badge bg-danger me-2">ERROR</span>
                                                Error
                                            {% elif log.event_type == 'baseline_update' %}
                                                <i class="bi bi-camera text-primary me-2"></i>
                                                <span class="badge bg-primary me-2">BASELINE</span>
                                                Baseline Captured
                                            {% else %}
                                                <i class="bi bi-info-circle text-secondary me-2"></i>
                                                <span class="badge bg-secondary me-2">{{ log.event_type|upper }}</span>
                                                {{ log.event_type.replace('_', ' ').title() }}
                                            {% endif %}
                                        </span>
                                        <small class="text-muted">{{ log.timestamp.strftime('%H:%M:%S') }}</small>
                                    </div>
                                </button>
                            </h2>
                            <div id="activity{{ loop.index }}" class="accordion-collapse collapse">
                                <div class="accordion-body small">
                                    <table class="table table-dark table-sm mb-0">
                                        <tr><th width="30%">Time:</th><td>{{ log.timestamp.strftime('%Y-%m-%d %H:%M:%S') }}</td></tr>
                                        <tr><th>Type:</th><td>{{ log.event_type }}</td></tr>
                                        <tr><th>Severity:</th><td><span class="badge bg-{{ 'danger' if log.severity == 'error' else 'warning' if log.severity == 'warning' else 'info' }}">{{ log.severity|upper }}</span></td></tr>
                                        {% if log.details %}
                                            {% if log.details.has_changes is defined %}
                                                <tr><th>Changes:</th><td>{{ 'Yes' if log.details.has_changes else 'No' }}</td></tr>
                                            {% endif %}
                                        {% endif %}
                                    </table>
                                </div>
                            </div>
                        </div>
                    {% endfor %}
                </div>
            {% else %}
                <p class="text-muted text-center">No recent activity</p>
            {% endif %}
        ''', recent_logs=recent_logs)

        baseline_status = 'unknown'
        baseline_color = 'secondary'
        baseline_text = 'UNKNOWN'
        baseline_icon = 'question-circle'
        if recent_logs:
            for log in reversed(recent_logs):
                if log.event_type == 'change_detected':
                    if log.details.get('has_changes') == False:
                        baseline_status = 'matches'
                        baseline_icon = 'check-circle'
                        baseline_color = 'success'
                        baseline_text = 'MATCHES'
                    elif log.details.get('has_changes') == True:
                        baseline_status = 'drift'
                        baseline_icon = 'exclamation-triangle'
                        baseline_color = 'warning'
                        baseline_text = 'DRIFT DETECTED'
                    break
        last_scan_time = 'Never'
        try:
            engine = get_fw_engine(fw_id)
            if engine:
                status = engine.get_status()
                last_scan_time = status.get('last_scan_time', 'Never')
                if last_scan_time and last_scan_time != 'Never':
                    last_scan_time = last_scan_time[:19]
        except:
            if recent_logs:
                for log in reversed(recent_logs):
                    if log.event_type == 'change_detected':
                        last_scan_time = log.timestamp.strftime('%Y-%m-%dT%H:%M:%S')
                        break
        return jsonify({
            'success': True,
            'html': activity_html,
            'has_new_change': has_new_change,
            'baseline_status': baseline_status,
            'baseline_icon': baseline_icon,
            'baseline_color': baseline_color,
            'baseline_text': baseline_text,
            'last_scan_time': last_scan_time
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/connectivity/http', methods=['GET'])
def fw_check_http(fw_id):
    from flask import current_app
    try:
        cache = current_app.config['health_check_cache']
        cached = cache.get(fw_id)
        if cached and 'http' in cached:
            result = cached['http']
            if result.status == 'pending':
                return jsonify({'success': False, 'status': 'pending', 'error': 'Check pending'})
            if result.status == 'online':
                resp = {'success': True, 'status': 'online'}
                if result.extra:
                    resp['protocol'] = result.extra.get('protocol', 'HTTPS')
                    resp['response_code'] = result.extra.get('response_code', 200)
                return jsonify(resp)
            # offline or error
            return jsonify({'success': False, 'status': result.status, 'error': result.error or 'Could not connect'})
        # No cached result yet
        return jsonify({'success': False, 'status': 'pending', 'error': 'Check pending'})
    except Exception as e:
        return jsonify({'success': False, 'status': 'error', 'error': str(e)})


@fw_bp.route('/api/connectivity/ssh', methods=['GET'])
def fw_check_ssh(fw_id):
    from flask import current_app
    try:
        cache = current_app.config['health_check_cache']
        cached = cache.get(fw_id)
        if cached and 'ssh' in cached:
            result = cached['ssh']
            if result.status == 'pending':
                return jsonify({'success': False, 'status': 'pending', 'error': 'Check pending'})
            port = result.extra.get('port', 22) if result.extra else 22
            if result.status == 'online':
                return jsonify({'success': True, 'status': 'online', 'port': port})
            # offline or error
            return jsonify({'success': False, 'status': result.status, 'port': port, 'error': result.error or f'Port {port} not reachable'})
        # No cached result yet
        return jsonify({'success': False, 'status': 'pending', 'error': 'Check pending'})
    except Exception as e:
        return jsonify({'success': False, 'status': 'error', 'error': str(e)})


@fw_bp.route('/api/test-ssh', methods=['POST'])
def fw_test_ssh(fw_id):
    deps = _get_app_deps()
    get_fw_settings = deps['get_fw_settings']
    from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient, SSHConnectionError
    try:
        settings = get_fw_settings(fw_id)
        username = request.json.get('username', '').strip()
        password = request.json.get('password', '')
        port = request.json.get('port', 22)
        auth_method = request.json.get('auth_method', 'password')
        private_key = request.json.get('private_key', '')

        # Fall back to saved credentials when fields are empty
        if not username:
            username = settings.ssh_username or settings.pfsense_username
        if not password and auth_method == 'password':
            password = settings.ssh_password or settings.pfsense_password
        if not private_key and auth_method == 'key':
            private_key = settings.ssh_private_key
        if not port:
            port = settings.ssh_port or 22

        host = settings.pfsense_host
        if not host:
            return jsonify({'success': False, 'error': 'pfSense host is not configured. Set it in the Connection tab first.'}), 400
        if not username:
            return jsonify({'success': False, 'error': 'SSH username is required. Set it in the SSH Configuration section or Connection tab.'}), 400

        # Clear any SSH cooldown before testing
        PFSenseSSHClient.clear_cooldown()

        ssh_client = PFSenseSSHClient(
            host=host,
            username=username,
            password=password if auth_method == 'password' else None,
            port=port,
            auth_method=auth_method,
            private_key=private_key if auth_method == 'key' else None
        )
        success = ssh_client.test_connection()
        return jsonify({'success': success, 'message': 'SSH connection successful!'})
    except SSHConnectionError as e:
        return jsonify({'success': False, 'error': str(e)}), 200
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/test-syslog', methods=['POST'])
def fw_test_syslog(fw_id):
    import socket
    from datetime import datetime
    try:
        host = request.json.get('host', '').strip()
        port = request.json.get('port', 514)
        if not host:
            return jsonify({'success': False, 'error': 'Syslog host is required'})
        timestamp = datetime.now().strftime('%Y-%m-%dT%H:%M:%S')
        hostname = socket.gethostname()
        message = f"<14>1 {timestamp} {hostname} DCM-APT-Manager - - - Test message"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        sock.sendto(message.encode('utf-8'), (host, port))
        sock.close()
        return jsonify({'success': True, 'message': f'Test message sent to {host}:{port}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@fw_bp.route('/api/diff')
def fw_get_diff(fw_id):
    """Get config diff for a specific firewall. Delegates to the original logic."""
    deps = _get_app_deps()
    PFSenseClient = deps['PFSenseClient']
    ConfigurationManager = deps['ConfigurationManager']
    firewall_registry = deps['firewall_registry']
    get_fw_settings = deps['get_fw_settings']
    import difflib, re
    try:
        settings = get_fw_settings(fw_id)
        pfsense_client = PFSenseClient(settings.pfsense_host, settings.pfsense_username, settings.pfsense_password)
        current_config = pfsense_client.get_config()
        config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
        baseline_config = config_manager.load_baseline(settings.baseline_id)
        baseline_xml = baseline_config.get('_raw_xml', '')
        current_xml = current_config.get('_raw_xml', '')
        if not baseline_xml or not current_xml:
            return jsonify({'success': False, 'error': 'Raw XML not available'})

        def normalize(line):
            line = re.sub(r'<time>\d+</time>', '<time>TIMESTAMP</time>', line)
            line = re.sub(r'<updated>\d+</updated>', '<updated>TIMESTAMP</updated>', line)
            line = re.sub(r'<created>\d+</created>', '<created>TIMESTAMP</created>', line)
            line = re.sub(r'<lastmod>\d+</lastmod>', '<lastmod>TIMESTAMP</lastmod>', line)
            return line.strip()

        def process(xml):
            lines, in_rev = [], False
            for line in xml.split('\n'):
                line = line.strip()
                if not line: continue
                if '<revision>' in line.lower(): in_rev = True; continue
                if '</revision>' in line.lower(): in_rev = False; continue
                if in_rev: continue
                lines.append(normalize(line))
            return lines

        bl = process(baseline_xml)
        cl = process(current_xml)
        diff = list(difflib.unified_diff(bl, cl, fromfile='Baseline', tofile='Current', lineterm=''))
        detailed = list(difflib.Differ().compare(bl, cl))
        added = [l for l in detailed if l.startswith('+ ')]
        removed = [l for l in detailed if l.startswith('- ')]
        return jsonify({
            'success': True, 'has_changes': len(added) > 0 or len(removed) > 0,
            'added_count': len(added), 'removed_count': len(removed),
            'unified_diff': diff, 'baseline_lines': bl, 'current_lines': cl,
            'changes_summary': {}
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@fw_bp.route('/api/diff/baselines', methods=['GET'])
def fw_compare_baselines(fw_id):
    """Compare two baselines for a specific firewall."""
    import difflib, re

    baseline1_id = request.args.get('baseline1')
    baseline2_id = request.args.get('baseline2')

    if not baseline1_id or not baseline2_id:
        return jsonify({'success': False, 'error': 'Both baseline1 and baseline2 parameters required'})

    deps = _get_app_deps()
    ConfigurationManager = deps['ConfigurationManager']
    firewall_registry = deps['firewall_registry']

    try:
        config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))

        baseline1 = config_manager.load_baseline(baseline1_id)
        baseline2 = config_manager.load_baseline(baseline2_id)

        baseline1_xml = baseline1.get('_raw_xml', '')
        baseline2_xml = baseline2.get('_raw_xml', '')

        if not baseline1_xml or not baseline2_xml:
            return jsonify({'success': False, 'error': 'Raw XML not available for comparison'})

        def normalize(line):
            line = re.sub(r'<time>\d+</time>', '<time>TIMESTAMP</time>', line)
            line = re.sub(r'<updated>\d+</updated>', '<updated>TIMESTAMP</updated>', line)
            line = re.sub(r'<created>\d+</created>', '<created>TIMESTAMP</created>', line)
            line = re.sub(r'<lastmod>\d+</lastmod>', '<lastmod>TIMESTAMP</lastmod>', line)
            return line.strip()

        def process(xml):
            lines, in_rev = [], False
            for line in xml.split('\n'):
                line = line.strip()
                if not line:
                    continue
                if '<revision>' in line.lower():
                    in_rev = True
                    continue
                if '</revision>' in line.lower():
                    in_rev = False
                    continue
                if in_rev:
                    continue
                lines.append(normalize(line))
            return lines

        lines1 = process(baseline1_xml)
        lines2 = process(baseline2_xml)

        diff = list(difflib.unified_diff(lines1, lines2, fromfile='Baseline 1', tofile='Baseline 2', lineterm=''))
        detailed = list(difflib.Differ().compare(lines1, lines2))
        added = [l for l in detailed if l.startswith('+ ')]
        removed = [l for l in detailed if l.startswith('- ')]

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


@fw_bp.route('/api/reset', methods=['POST'])
def fw_reset(fw_id):
    """Reset a specific firewall's data."""
    deps = _get_app_deps()
    firewall_registry = deps['firewall_registry']
    from dcm_pfsense_apt_manager.web.app import reset_fw_engine
    import shutil
    try:
        reset_fw_engine(fw_id)
        fw_dir = firewall_registry.get_firewall_dir(fw_id)
        if fw_dir.exists():
            shutil.rmtree(fw_dir)
            fw_dir.mkdir(parents=True, exist_ok=True)
        return jsonify({'success': True, 'message': 'Firewall data reset.'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/enforce/stream', methods=['GET'])
def fw_enforce_stream(fw_id):
    """Proxy to the original enforce/stream with firewall context."""
    deps = _get_app_deps()
    ConfigurationManager = deps['ConfigurationManager']
    PFSenseClient = deps['PFSenseClient']
    ChangeLogger = deps['ChangeLogger']
    firewall_registry = deps['firewall_registry']
    get_fw_settings = deps['get_fw_settings']
    get_fw_engine = deps['get_fw_engine']
    from dcm_pfsense_apt_manager.web.app import _fw_engines
    import queue, json

    selected_baseline_id = request.args.get('baseline_id', None)

    # Capture task queue reference BEFORE entering the generator so it
    # survives after the request context is torn down.
    from flask import current_app
    from dcm_pfsense_apt_manager.core.task_queue import TaskType
    tq = current_app.config.get('task_queue')

    # Create IN_PROGRESS task immediately so it shows in the task view
    enforce_task_id = None
    if tq:
        try:
            ip_task = tq.record_in_progress(TaskType.ENFORCEMENT, fw_id)
            enforce_task_id = ip_task.id
        except Exception:
            pass

    def generate():
        message_queue = queue.Queue()
        result_holder = {'result': None}

        def progress_callback(message):
            message_queue.put(message)

        def run_enforcement():
            try:
                settings = get_fw_settings(fw_id)
                baseline_id = selected_baseline_id if selected_baseline_id else settings.baseline_id
                config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
                baseline_config = config_manager.load_baseline(baseline_id)
                message_queue.put(f"Using baseline: {baseline_id[:16]}...")
                if '_raw_xml' in baseline_config:
                    config_xml = baseline_config['_raw_xml'].encode('utf-8')
                else:
                    pfsense_client = PFSenseClient(settings.pfsense_host, settings.pfsense_username, settings.pfsense_password)
                    config_xml = pfsense_client._dict_to_pfsense_xml(baseline_config)

                if settings.enforcement_method == 'ssh':
                    from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient
                    ssh_username = settings.ssh_username or settings.pfsense_username
                    ssh_password = settings.ssh_password or settings.pfsense_password
                    ssh_auth_method = settings.ssh_auth_method or 'password'
                    ssh_private_key = settings.ssh_private_key if ssh_auth_method == 'key' else None
                    ssh_client = None
                    try:
                        engine = _fw_engines.get(fw_id)
                        if engine:
                            engine.settings = settings
                            ssh_client = engine._get_ssh_client()
                    except:
                        ssh_client = None
                    if ssh_client is None:
                        ssh_client = PFSenseSSHClient(
                            host=settings.pfsense_host, username=ssh_username,
                            password=ssh_password if ssh_auth_method == 'password' else None,
                            port=settings.ssh_port or 22, auth_method=ssh_auth_method,
                            private_key=ssh_private_key
                        )
                    success, msg, console_output = ssh_client.restore_config(
                        config_xml, progress_callback=progress_callback,
                        use_sudo=getattr(settings, 'ssh_sudo_enabled', False),
                        legacy_reload=getattr(settings, 'ssh_legacy_reload', False)
                    )
                    result_holder['result'] = {'success': success, 'message': msg, 'baseline_id': baseline_id}
                else:
                    message_queue.put(f"Using {settings.enforcement_method} method...")
                    engine = get_fw_engine(fw_id)
                    result = engine.enforce_baseline()
                    for line in (result.console_output or []):
                        message_queue.put(line)
                    result_holder['result'] = {'success': result.success, 'message': result.error or 'Complete', 'baseline_id': baseline_id}
            except Exception as e:
                message_queue.put(f"✗ ERROR: {str(e)}")
                result_holder['result'] = {'success': False, 'message': str(e), 'baseline_id': None}
            finally:
                message_queue.put(None)

        thread = threading.Thread(target=run_enforcement)
        thread.start()
        while True:
            try:
                message = message_queue.get(timeout=120)
                if message is None:
                    result = result_holder.get('result', {'success': False, 'message': 'Unknown', 'baseline_id': None})
                    try:
                        change_logger = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))
                        change_logger.log_enforcement({
                            'success': result['success'], 'components': ['all'] if result['success'] else [],
                            'error': result['message'] if not result['success'] else None,
                            'method': 'manual_stream', 'baseline_id': result.get('baseline_id', 'unknown')
                        })
                    except:
                        pass
                    # Log to task queue for central task view
                    try:
                        if tq and enforce_task_id:
                            from dcm_pfsense_apt_manager.core.task_queue import TaskStatus
                            status = TaskStatus.COMPLETED if result['success'] else TaskStatus.FAILED
                            tq.update_task(
                                enforce_task_id,
                                status=status,
                                result=result,
                                error=result.get('message') if not result['success'] else None,
                            )
                    except:
                        pass
                    yield f"data: {json.dumps({'type': 'complete', 'success': result['success'], 'message': result['message']})}\n\n"
                    break
                else:
                    yield f"data: {json.dumps({'type': 'progress', 'message': message})}\n\n"
            except queue.Empty:
                yield f"data: {json.dumps({'type': 'keepalive'})}\n\n"
        thread.join(timeout=5)

    return Response(generate(), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no'})


@fw_bp.route('/api/update-credentials', methods=['POST'])
def fw_update_credentials(fw_id):
    """Update web interface credentials (global, not per-firewall)."""
    from dcm_pfsense_apt_manager.web.app import users, save_web_credentials
    from werkzeug.security import generate_password_hash
    try:
        new_username = request.json.get('username', '').strip()
        new_password = request.json.get('password', '')
        if not new_username or not new_password:
            return jsonify({'success': False, 'error': 'Username and password required'}), 400
        if len(new_password) < 6:
            return jsonify({'success': False, 'error': 'Password must be at least 6 characters'}), 400
        password_hash = generate_password_hash(new_password)
        users.clear()
        users[new_username] = password_hash
        save_web_credentials(new_username, password_hash)
        return jsonify({'success': True, 'message': 'Credentials updated.'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Proxy hardening/session routes to the original app.py handlers
# These routes forward to the original handlers with firewall context
# ============================================

@fw_bp.route('/api/hardening/<path:subpath>', methods=['GET', 'POST'])
def fw_hardening_proxy(fw_id, subpath):
    """Proxy hardening API calls to the original handlers with firewall context."""
    from flask import current_app, g
    
    # Store firewall context in Flask's g object (thread-safe, per-request)
    g.fw_id = fw_id
    g.fw_settings_override = lambda: _get_app_deps()['get_fw_settings'](fw_id)
    try:
        g.fw_engine_override = _get_app_deps()['get_fw_engine'](fw_id)
    except:
        g.fw_engine_override = None
    
    original_url = f'/api/hardening/{subpath}'
    adapter = current_app.url_map.bind('')
    try:
        endpoint, values = adapter.match(original_url, method=request.method)
        return current_app.view_functions[endpoint](**values)
    except Exception as e:
        return jsonify({'success': False, 'error': f'Route not found: {original_url}'}), 404


@fw_bp.route('/api/sessions/<path:subpath>', methods=['GET', 'POST'])
def fw_sessions_proxy(fw_id, subpath):
    """Proxy session API calls to the original handlers with firewall context."""
    from flask import current_app, g
    
    g.fw_id = fw_id
    g.fw_settings_override = lambda: _get_app_deps()['get_fw_settings'](fw_id)
    try:
        g.fw_engine_override = _get_app_deps()['get_fw_engine'](fw_id)
    except:
        g.fw_engine_override = None
    
    original_url = f'/api/sessions/{subpath}'
    adapter = current_app.url_map.bind('')
    try:
        endpoint, values = adapter.match(original_url, method=request.method)
        return current_app.view_functions[endpoint](**values)
    except Exception as e:
        return jsonify({'success': False, 'error': f'Route not found: {original_url}'}), 404


@fw_bp.route('/api/pfctl/<path:subpath>', methods=['GET', 'POST'])
def fw_pfctl_proxy(fw_id, subpath):
    """Proxy pfctl API calls to the original handlers with firewall context."""
    from flask import current_app, g
    
    g.fw_id = fw_id
    g.fw_settings_override = lambda: _get_app_deps()['get_fw_settings'](fw_id)
    try:
        g.fw_engine_override = _get_app_deps()['get_fw_engine'](fw_id)
    except:
        g.fw_engine_override = None
    
    original_url = f'/api/pfctl/{subpath}'
    adapter = current_app.url_map.bind('')
    try:
        endpoint, values = adapter.match(original_url, method=request.method)
        return current_app.view_functions[endpoint](**values)
    except Exception as e:
        return jsonify({'success': False, 'error': f'Route not found: {original_url}'}), 404


@fw_bp.route('/api/sounds/triggers', methods=['GET'])
def fw_sounds_triggers(fw_id):
    """Get sound triggers for this firewall."""
    import json
    deps = _get_app_deps()
    firewall_registry = deps['firewall_registry']
    try:
        fw_dir = firewall_registry.get_firewall_dir(fw_id)
        sound_trigger_file = fw_dir / 'sound_triggers.json'
        triggers = []
        if sound_trigger_file.exists():
            try:
                with open(sound_trigger_file, 'r') as f:
                    triggers = json.load(f)
            except:
                pass
        if triggers:
            with open(sound_trigger_file, 'w') as f:
                json.dump([], f)
        return jsonify({'success': True, 'triggers': triggers})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/notifications', methods=['GET'])
def fw_notifications(fw_id):
    """Get notifications for this firewall."""
    import json
    deps = _get_app_deps()
    firewall_registry = deps['firewall_registry']
    try:
        fw_dir = firewall_registry.get_firewall_dir(fw_id)
        notifications_file = fw_dir / 'notifications.json'
        notifications = []
        if notifications_file.exists():
            try:
                with open(notifications_file, 'r') as f:
                    notifications = json.load(f)
            except:
                pass
        return jsonify({'success': True, 'notifications': notifications})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@fw_bp.route('/api/baseline/download/<baseline_id>', methods=['GET'])
def fw_download_baseline(fw_id, baseline_id):
    """Download a baseline for this firewall."""
    deps = _get_app_deps()
    ConfigurationManager = deps['ConfigurationManager']
    firewall_registry = deps['firewall_registry']
    try:
        config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
        baseline_config = config_manager.load_baseline(baseline_id)
        if '_raw_xml' in baseline_config:
            xml_content = baseline_config['_raw_xml']
        else:
            xml_content = '<pfsense>No raw XML available</pfsense>'
        return Response(xml_content, mimetype='application/xml',
                        headers={'Content-Disposition': f'attachment; filename=pfsense-baseline-{baseline_id[:16]}.xml'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
