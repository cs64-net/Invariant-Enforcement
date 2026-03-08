"""
Web Interface for DCM Pfsense APT Manager.

This module provides the Flask-based web interface with HTTP Basic Authentication.
"""

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, Response, session
from flask_httpauth import HTTPBasicAuth
from flask_socketio import SocketIO
from werkzeug.security import generate_password_hash, check_password_hash
from pathlib import Path
import sys
import os
import logging
import threading
import time
import atexit
import signal
import secrets

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from dcm_pfsense_apt_manager.core.pfsense_client import PFSenseClient, PFSenseConnectionError
from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager
from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger
from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager, Settings
from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine
from dcm_pfsense_apt_manager.core.ssh_client import SSHConnectionError
from dcm_pfsense_apt_manager.core.firewall_registry import FirewallRegistry
from dcm_pfsense_apt_manager.web.auth_routes import auth_bp
from dcm_pfsense_apt_manager.web.user_mgmt_routes import user_mgmt_bp
from dcm_pfsense_apt_manager.core.user_store import UserStore, migrate_from_basic_auth
from dcm_pfsense_apt_manager.web.auth_helpers import get_current_user, login_required, role_required

# Initialize Flask app
app = Flask(__name__)
app.secret_key = 'dcm-pfsense-apt-manager-secret-key-change-in-production'
auth = HTTPBasicAuth()

# Initialize Flask-SocketIO
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')
app.config['socketio'] = socketio

# Register firewall-scoped blueprint
from dcm_pfsense_apt_manager.web.fw_routes import fw_bp
app.register_blueprint(fw_bp)

# Register domain-specific Blueprints
from dcm_pfsense_apt_manager.web.hardening_routes import hardening_bp
from dcm_pfsense_apt_manager.web.sessions_routes import sessions_bp
from dcm_pfsense_apt_manager.web.blocklist_routes import blocklist_bp
from dcm_pfsense_apt_manager.web.baseline_routes import baseline_bp
from dcm_pfsense_apt_manager.web.monitoring_routes import monitoring_bp
from dcm_pfsense_apt_manager.web.task_routes import task_bp
from dcm_pfsense_apt_manager.web.activity_log_routes import activity_log_bp

app.register_blueprint(hardening_bp)
app.register_blueprint(sessions_bp)
app.register_blueprint(blocklist_bp)
app.register_blueprint(baseline_bp)
app.register_blueprint(monitoring_bp)
app.register_blueprint(task_bp)
app.register_blueprint(activity_log_bp)
app.register_blueprint(auth_bp)
app.register_blueprint(user_mgmt_bp)

# Register terminal blueprint and SocketIO namespace
from dcm_pfsense_apt_manager.web.terminal_routes import fw_terminal_bp, TerminalNamespace
app.register_blueprint(fw_terminal_bp)
socketio.on_namespace(TerminalNamespace('/terminal'))

# Session cookie security configuration
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_NAME'] = 'invariant_enforcement_session'


def _init_auth():
    """Initialize session-based auth: secret key, UserStore, and migration."""
    # Generate/load session secret key
    secret_key_path = os.path.join('config', 'session_secret.key')
    os.makedirs('config', exist_ok=True)
    if os.path.exists(secret_key_path):
        with open(secret_key_path, 'rb') as f:
            app.secret_key = f.read()
    else:
        secret = os.urandom(32)
        with open(secret_key_path, 'wb') as f:
            f.write(secret)
        os.chmod(secret_key_path, 0o600)
        app.secret_key = secret

    # Initialize UserStore
    store_path = os.path.join('config', 'users.json')
    old_creds_path = os.path.join('config', 'web_credentials.json')

    user_store = UserStore(store_path)

    # If old basic auth credentials exist, migrate them
    if os.path.exists(old_creds_path):
        migrate_from_basic_auth(old_creds_path, user_store)

    app.config['user_store'] = user_store


_init_auth()


# ============================================
# SocketIO Event Handlers
# ============================================

def _check_drift_from_log(fw_id):
    """Check drift status from the change log for a firewall.

    Returns True if the most recent change_detected entry shows drift,
    False otherwise.  Used as a fallback when the engine has no in-memory
    state yet (e.g. first scan hasn't completed).
    """
    try:
        log_file = firewall_registry.get_log_file(fw_id)
        change_logger_inst = ChangeLogger(str(log_file))
        recent = change_logger_inst.get_logs()[-20:]
        for entry in reversed(recent):
            if getattr(entry, 'event_type', None) == 'change_detected':
                details = getattr(entry, 'details', {}) or {}
                return bool(details.get('has_changes', False))
    except Exception:
        pass
    return False

@socketio.on('connect')
def handle_connect():
    """Reject unauthenticated WebSocket connections."""
    if not session.get('user_id'):
        return False  # Reject connection


@socketio.on('request_baseline_status')
def handle_request_baseline_status():
    """Return current baseline match state for all firewalls."""
    from flask_socketio import emit
    from datetime import datetime

    firewalls_status = []
    firewalls = firewall_registry.list_firewalls()

    for fw in firewalls:
        fw_id = fw.id
        has_drift = False
        last_scan_time = None

        # Check if there's a running engine for this firewall
        with _fw_engines_lock:
            engine = _fw_engines.get(fw_id)

        if engine:
            status = engine.get_status()
            last_scan_time = status.get('last_scan_time')
            # _previous_baseline_match is a Dict[str, Optional[bool]]
            # keyed by firewall ID. Look up this specific firewall.
            prev_match_dict = getattr(engine, '_previous_baseline_match', {})
            if isinstance(prev_match_dict, dict):
                prev_match = prev_match_dict.get(fw_id)
                if prev_match is not None:
                    has_drift = not prev_match  # True = matches baseline, so not True = no drift
                else:
                    # No scan completed yet for this firewall — fall back to change log
                    has_drift = _check_drift_from_log(fw_id)
            else:
                has_drift = False

        firewalls_status.append({
            'firewall_id': fw_id,
            'firewall_name': fw.name,
            'has_drift': has_drift,
            'last_scan_time': last_scan_time,
        })

    emit('baseline_status', {'firewalls': firewalls_status})


@app.context_processor
def inject_current_user():
    """Make current_user available in all templates."""
    return {'current_user': get_current_user()}

# Initialize logger
logger = logging.getLogger(__name__)

# Serve sounds directory as static files
SOUNDS_DIR = Path(__file__).parent / 'sounds'

@app.route('/sounds/<path:filename>')
@login_required
def serve_sound(filename):
    """Serve sound files."""
    from flask import send_from_directory
    return send_from_directory(SOUNDS_DIR, filename)

# Serve logo from assets directory
LOGO_DIR = Path(__file__).parent / 'assets'

@app.route('/assets/logo.svg')
def serve_logo_svg():
    from flask import send_from_directory
    return send_from_directory(LOGO_DIR, 'logo.svg', mimetype='image/svg+xml')

@app.route('/assets/logo.png')
def serve_logo_png():
    from flask import send_from_directory
    return send_from_directory(LOGO_DIR, 'logo.png', mimetype='image/png')

@app.route('/assets/terminal.js')
@login_required
def serve_terminal_js():
    from flask import send_from_directory
    return send_from_directory(LOGO_DIR, 'terminal.js', mimetype='application/javascript')


@app.route('/api/health', methods=['GET'])
def health_check():
    """Lightweight health endpoint for Docker healthcheck. No auth, no pfSense connection."""
    return jsonify({'status': 'ok'}), 200


@app.route('/api/sounds/triggers', methods=['GET'])
@login_required
def get_sound_triggers():
    """Get pending sound triggers to play."""
    try:
        import json
        sound_trigger_file = DEFAULT_CONFIG_DIR / 'sound_triggers.json'
        
        triggers = []
        if sound_trigger_file.exists():
            try:
                with open(sound_trigger_file, 'r') as f:
                    triggers = json.load(f)
            except:
                pass
        
        # Clear triggers after reading
        if triggers:
            with open(sound_trigger_file, 'w') as f:
                json.dump([], f)
        
        return jsonify({'success': True, 'triggers': triggers})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/notifications', methods=['GET'])
@login_required
def get_notifications():
    """Get pending notifications."""
    try:
        import json
        notifications_file = DEFAULT_CONFIG_DIR / 'notifications.json'
        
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


@app.route('/api/notifications/mark-read', methods=['POST'])
@login_required
def mark_notification_read():
    """Mark a notification as read."""
    try:
        import json
        data = request.get_json()
        notification_index = data.get('index', -1)
        
        notifications_file = DEFAULT_CONFIG_DIR / 'notifications.json'
        notifications = []
        
        if notifications_file.exists():
            try:
                with open(notifications_file, 'r') as f:
                    notifications = json.load(f)
            except:
                pass
        
        if 0 <= notification_index < len(notifications):
            notifications[notification_index]['read'] = True
            with open(notifications_file, 'w') as f:
                json.dump(notifications, f, indent=2, default=str)
        
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# Support Docker environment variable for data directory
DATA_DIR = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
DEFAULT_CONFIG_DIR = Path(DATA_DIR)
DEFAULT_CONFIG_FILE = DEFAULT_CONFIG_DIR / 'config.json'
DEFAULT_BASELINE_DIR = DEFAULT_CONFIG_DIR / 'baselines'
DEFAULT_LOG_FILE = DEFAULT_CONFIG_DIR / 'changes.log'

# Multi-firewall registry
firewall_registry = FirewallRegistry(DATA_DIR)

# Per-firewall monitoring engines: {fw_id: MonitoringEngine}
_fw_engines = {}
_fw_engines_lock = threading.Lock()
_fw_engine_failures = {}  # {fw_id: timestamp}
_ENGINE_RETRY_COOLDOWN = 30

# Global monitoring engine instance (legacy, used for backward compat)
monitoring_engine = None
monitoring_engine_lock = threading.Lock()  # Thread-safe engine access
_engine_last_failure_time = 0  # Timestamp of last engine creation failure

# ============================================
# Concurrency Layer Initialization
# ============================================

from dcm_pfsense_apt_manager.core.task_queue import TaskQueue
from dcm_pfsense_apt_manager.core.task_executor import TaskExecutor
from dcm_pfsense_apt_manager.core.engine_cache import EngineCache

# Load concurrency settings from SettingsManager
_settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
try:
    _init_settings = _settings_manager.load_settings()
except Exception:
    _init_settings = Settings()

_max_workers = getattr(_init_settings, 'max_workers', 4)
_max_queue_size = getattr(_init_settings, 'max_queue_size', 100)
_task_timeout = getattr(_init_settings, 'task_timeout', 300)

# Initialize TaskQueue with persistence
_task_queue_path = str(DEFAULT_CONFIG_DIR / 'task_queue.json')
task_queue = TaskQueue(persist_path=_task_queue_path, max_size=_max_queue_size)
task_queue.load()

# Initialize EngineCache as the engine_provider for TaskExecutor
engine_cache = EngineCache(registry=firewall_registry, cooldown=_ENGINE_RETRY_COOLDOWN)
engine_cache.set_task_queue(task_queue)
engine_cache.set_app(app)

# Initialize TaskExecutor wired to the queue and engine cache
task_executor = TaskExecutor(
    task_queue=task_queue,
    engine_provider=engine_cache.get_engine,
    max_workers=_max_workers,
    task_timeout=_task_timeout,
)

# Start the TaskExecutor dispatch loop so queued tasks are actually executed
task_executor.start()

# ============================================
# Health Check Layer Initialization
# ============================================

from dcm_pfsense_apt_manager.core.health_check_cache import HealthCheckCache
from dcm_pfsense_apt_manager.core.health_check_scheduler import HealthCheckScheduler

health_check_cache = HealthCheckCache()
health_check_scheduler = HealthCheckScheduler(
    registry=firewall_registry,
    cache=health_check_cache,
    get_fw_settings=lambda fw_id: SettingsManager(
        str(firewall_registry.get_config_file(fw_id))
    ).load_settings(),
    default_interval=getattr(_init_settings, 'health_check_interval', 30),
    default_cooldown=getattr(_init_settings, 'health_check_ssh_cooldown', 60),
    task_queue=task_queue,
)
health_check_scheduler.start()

# Register health check routes Blueprint
from dcm_pfsense_apt_manager.web.health_check_routes import health_check_bp
app.register_blueprint(health_check_bp)

# Store singletons in app.config so Blueprints can access them via current_app
app.config['task_queue'] = task_queue
app.config['task_executor'] = task_executor
app.config['engine_cache'] = engine_cache
app.config['settings_manager'] = _settings_manager
app.config['health_check_cache'] = health_check_cache
app.config['health_check_scheduler'] = health_check_scheduler
app.config['firewall_registry'] = firewall_registry

# ============================================
# Graceful Shutdown Handling
# ============================================

def _graceful_shutdown(*_args):
    """Shut down the concurrency layer cleanly.

    Called via ``atexit`` (normal exit) and on SIGTERM / SIGINT so that
    Docker ``docker stop`` and Ctrl-C both trigger a clean teardown.
    """
    logger.info("Graceful shutdown initiated")
    try:
        health_check_scheduler.stop()
    except Exception:
        logger.error("Error shutting down HealthCheckScheduler", exc_info=True)
    try:
        task_executor.shutdown(timeout=30)
    except Exception:
        logger.error("Error shutting down TaskExecutor", exc_info=True)
    try:
        engine_cache.shutdown_all()
    except Exception:
        logger.error("Error shutting down EngineCache", exc_info=True)
    try:
        task_queue.persist()
    except Exception:
        logger.error("Error persisting TaskQueue during shutdown", exc_info=True)
    logger.info("Graceful shutdown complete")

atexit.register(_graceful_shutdown)
signal.signal(signal.SIGTERM, _graceful_shutdown)
signal.signal(signal.SIGINT, _graceful_shutdown)


# ============================================
# Restore on Restart — resume monitoring/enforcement from previous state
# ============================================

def _restore_on_restart():
    """On startup, check global settings and restore monitoring state.

    If 'restore_on_restart' is enabled (default: True), iterate all firewalls
    and re-start monitoring for those that had config_monitoring_enabled=True.
    Enforcement state is preserved in settings — the engine honours it once running.

    If disabled, disable enforcement and monitoring flags for any firewall that
    had them enabled (since monitoring won't be running).

    Runs in a background thread with a short delay and retries, because
    PFSenseClient._login() connects to the firewall during __init__ and
    the network may not be ready at container startup.
    """
    import time as _time

    def _do_restore():
        _time.sleep(5)  # Wait for network to be ready
        try:
            gs = _load_global_settings()
            restore = gs.get('restore_on_restart', True)

            firewalls = firewall_registry.list_firewalls()
            if not firewalls:
                return

            for fw in firewalls:
                fw_id = fw.id
                try:
                    config_file = firewall_registry.get_config_file(fw_id)
                    sm = SettingsManager(str(config_file))
                    settings = sm.load_settings()

                    if restore and settings.config_monitoring_enabled:
                        # Try up to 3 times with 10s delay between attempts
                        started = False
                        for attempt in range(3):
                            try:
                                from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager
                                from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger
                                from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine as _ME
                                from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient

                                PFSenseSSHClient.clear_cooldown()

                                pf_client = PFSenseClient(
                                    settings.pfsense_host,
                                    settings.pfsense_username,
                                    settings.pfsense_password,
                                )
                                cfg_mgr = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
                                chg_log = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))
                                engine = _ME(pf_client, cfg_mgr, settings, chg_log)
                                engine.set_task_queue(task_queue, fw_id)
                                engine.set_app(app)

                                with _fw_engines_lock:
                                    _fw_engines[fw_id] = engine
                                    _fw_engine_failures.pop(fw_id, None)
                                engine.start_monitoring()
                                logger.info("Restored monitoring for firewall %s (attempt %d)", fw_id, attempt + 1)
                                started = True
                                break
                            except Exception:
                                logger.warning(
                                    "Restore attempt %d failed for firewall %s, retrying in 10s",
                                    attempt + 1, fw_id, exc_info=True,
                                )
                                _time.sleep(10)

                        if not started:
                            logger.error("Failed to restore monitoring for firewall %s after 3 attempts", fw_id)

                    elif not restore:
                        # Monitoring won't run — disable both monitoring and enforcement
                        changed = False
                        if settings.enforcement_enabled:
                            sm.set('enforcement_enabled', False)
                            changed = True
                        if settings.config_monitoring_enabled:
                            sm.set('config_monitoring_enabled', False)
                            changed = True
                        if changed:
                            logger.info(
                                "Disabled monitoring/enforcement for firewall %s (restore_on_restart=off)",
                                fw_id,
                            )
                except Exception:
                    logger.warning("Failed to process firewall %s during restore", fw_id, exc_info=True)

            # --- Auto-create persistent SSH terminal sessions ---
            # For firewalls with ssh_keep_alive enabled, pre-create the
            # persistent terminal session so it's ready when the user opens
            # the SSH Terminal panel.
            _time.sleep(2)  # Brief pause after monitoring restore
            for fw in firewalls:
                fw_id = fw.id
                try:
                    config_file = firewall_registry.get_config_file(fw_id)
                    sm = SettingsManager(str(config_file))
                    fw_settings = sm.load_settings()
                    if fw_settings.ssh_keep_alive:
                        from dcm_pfsense_apt_manager.web.terminal_routes import _get_session_manager
                        with app.app_context():
                            mgr = _get_session_manager()
                            mgr.ensure_persistent_session(fw_id, 'system')
                            logger.info("Auto-created persistent SSH session for firewall %s", fw_id)
                except Exception:
                    logger.warning(
                        "Failed to auto-create persistent SSH session for firewall %s",
                        fw_id, exc_info=True,
                    )

        except Exception:
            logger.warning("Restore on restart failed", exc_info=True)

    t = threading.Thread(target=_do_restore, daemon=True, name="RestoreOnRestart")
    t.start()


_restore_on_restart()

# Credentials file path
CREDENTIALS_FILE = DEFAULT_CONFIG_DIR / 'web_credentials.json'

def load_web_credentials():
    """Load web interface credentials from file."""
    if CREDENTIALS_FILE.exists():
        try:
            import json
            with open(CREDENTIALS_FILE, 'r') as f:
                creds = json.load(f)
                return creds.get('username', 'admin'), creds.get('password_hash', generate_password_hash('admin'))
        except:
            pass
    return 'admin', generate_password_hash('admin')

def save_web_credentials(username, password_hash):
    """Save web interface credentials to file."""
    import json
    DEFAULT_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CREDENTIALS_FILE, 'w') as f:
        json.dump({'username': username, 'password_hash': password_hash}, f)
    CREDENTIALS_FILE.chmod(0o600)

# Load credentials on startup
_username, _password_hash = load_web_credentials()
users = {
    _username: _password_hash
}


# Add current year and settings to all templates
@app.context_processor
def inject_globals():
    from datetime import datetime
    
    # Inject firewall_id and firewall_profile if in a firewall-scoped route
    fw_id = None
    fw_profile = None
    settings = None
    
    if request.view_args and 'fw_id' in request.view_args:
        fw_id = request.view_args['fw_id']
        fw_profile = firewall_registry.get_firewall(fw_id)
        # Use per-firewall settings when in firewall context
        try:
            settings = get_fw_settings(fw_id)
        except:
            settings = None
    else:
        try:
            settings = get_settings()
        except:
            settings = None
    
    return {
        'current_year': datetime.now().year,
        'settings': settings,
        'firewall_id': fw_id,
        'firewall_profile': fw_profile,
        'show_welcome': not _load_global_settings().get('welcome_dismissed', False),
    }


@auth.verify_password
def verify_password(username, password):
    """Verify HTTP Basic Auth credentials."""
    if username in users and check_password_hash(users.get(username), password):
        return username
    return None


@auth.error_handler
def auth_error(status):
    """Handle authentication errors."""
    return jsonify({'error': 'Unauthorized access'}), 401


def get_settings():
    """Load current settings. Checks for per-firewall override via Flask g."""
    from flask import g
    if hasattr(g, 'fw_settings_override') and g.fw_settings_override:
        return g.fw_settings_override()
    settings_manager = SettingsManager(str(DEFAULT_CONFIG_FILE))
    return settings_manager.load_settings()


def get_monitoring_engine():
    """Get or create monitoring engine instance (thread-safe creation only).
    
    CRITICAL: Only ONE engine instance should ever exist per firewall.
    Checks for per-firewall override via Flask g first.
    Caches failures for _ENGINE_RETRY_COOLDOWN seconds to avoid repeated slow timeouts.
    """
    from flask import g
    if hasattr(g, 'fw_engine_override') and g.fw_engine_override is not None:
        return g.fw_engine_override
    
    global monitoring_engine, _engine_last_failure_time
    
    # Only use lock for creation, not for access
    if monitoring_engine is None:
        # Check if we recently failed — skip retry during cooldown
        now = time.time()
        if now - _engine_last_failure_time < _ENGINE_RETRY_COOLDOWN:
            raise PFSenseConnectionError(
                "pfSense connection recently failed. Will retry automatically in "
                f"{int(_ENGINE_RETRY_COOLDOWN - (now - _engine_last_failure_time))}s."
            )
        
        with monitoring_engine_lock:
            # Double-check pattern: check again inside lock
            if monitoring_engine is None:
                # Re-check cooldown inside lock too
                now = time.time()
                if now - _engine_last_failure_time < _ENGINE_RETRY_COOLDOWN:
                    raise PFSenseConnectionError(
                        "pfSense connection recently failed. Will retry automatically."
                    )
                try:
                    settings = get_settings()
                    
                    pfsense_client = PFSenseClient(
                        settings.pfsense_host,
                        settings.pfsense_username,
                        settings.pfsense_password
                    )
                    
                    config_manager = ConfigurationManager(str(DEFAULT_BASELINE_DIR))
                    change_logger = ChangeLogger(str(DEFAULT_LOG_FILE))
                    
                    monitoring_engine = MonitoringEngine(
                        pfsense_client,
                        config_manager,
                        settings,
                        change_logger
                    )
                    _engine_last_failure_time = 0  # Reset on success
                    logger.info("Created new monitoring engine instance")
                    
                except Exception as e:
                    _engine_last_failure_time = time.time()
                    logger.error(f"Failed to create monitoring engine: {e}", exc_info=True)
                    raise
    else:
        # Engine already exists - verify it's the only one
        if monitoring_engine._monitor_thread and monitoring_engine._monitor_thread.is_alive():
            logger.debug("Monitoring engine already running")
        else:
            logger.debug("Monitoring engine exists but thread not alive")
    
    return monitoring_engine


# ============================================
# Multi-Firewall Helper Functions
# ============================================

def get_fw_settings(fw_id):
    """Load settings for a specific firewall."""
    config_file = firewall_registry.get_config_file(fw_id)
    settings_manager = SettingsManager(str(config_file))
    return settings_manager.load_settings()


def get_fw_engine(fw_id):
    """Get or create monitoring engine for a specific firewall."""
    global _fw_engines, _fw_engine_failures

    if fw_id in _fw_engines and _fw_engines[fw_id] is not None:
        return _fw_engines[fw_id]

    now = time.time()
    if fw_id in _fw_engine_failures and now - _fw_engine_failures[fw_id] < _ENGINE_RETRY_COOLDOWN:
        raise PFSenseConnectionError("pfSense connection recently failed. Will retry automatically.")

    with _fw_engines_lock:
        if fw_id in _fw_engines and _fw_engines[fw_id] is not None:
            return _fw_engines[fw_id]

        try:
            settings = get_fw_settings(fw_id)
            pfsense_client = PFSenseClient(
                settings.pfsense_host,
                settings.pfsense_username,
                settings.pfsense_password
            )
            config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
            change_logger = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))

            engine = MonitoringEngine(
                pfsense_client,
                config_manager,
                settings,
                change_logger
            )
            engine.set_task_queue(task_queue, fw_id)
            engine.set_app(app)
            _fw_engines[fw_id] = engine
            _fw_engine_failures.pop(fw_id, None)
            logger.info(f"Created monitoring engine for firewall {fw_id}")
            return engine
        except Exception as e:
            _fw_engine_failures[fw_id] = time.time()
            logger.error(f"Failed to create engine for firewall {fw_id}: {e}")
            raise


def reset_fw_engine(fw_id):
    """Stop and remove the monitoring engine for a firewall."""
    global _fw_engines, _fw_engine_failures
    with _fw_engines_lock:
        engine = _fw_engines.pop(fw_id, None)
        _fw_engine_failures.pop(fw_id, None)
        if engine:
            try:
                engine.stop_monitoring()
            except:
                pass


# ============================================
# Central Firewalls View
# ============================================

@app.route('/')
@login_required
def firewalls_page():
    """Central view showing all registered firewalls."""
    firewalls = firewall_registry.list_firewalls()
    return render_template('central_firewalls.html', firewalls=firewalls)


@app.route('/task-queue')
@login_required
def task_queue_page():
    """Central task queue page."""
    return render_template('central_task_queue.html')


@app.route('/activity-log')
@login_required
def activity_log_page():
    """Central activity log page."""
    return render_template('central_activity_log.html')


@app.route('/guide')
@login_required
def central_guide_page():
    """Central guide page."""
    return render_template('central_guide.html')


@app.route('/users-page')
@login_required
@role_required('admin')
def users_page():
    """Central user management page (admin only)."""
    return render_template('central_users.html')


@app.route('/api/firewalls/test', methods=['POST'])
@login_required
@role_required('admin')
def test_new_firewall():
    """Test connection to a new firewall before adding."""
    try:
        data = request.get_json()
        host = data.get('host', '').strip()
        username = data.get('username', '').strip()
        password = data.get('password', '')

        if not all([host, username, password]):
            return jsonify({'success': False, 'error': 'All fields are required'})

        client = PFSenseClient(host, username, password)
        client.test_connection()
        return jsonify({'success': True, 'message': 'Connection successful!'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/firewalls/add', methods=['POST'])
@login_required
@role_required('admin')
def add_firewall():
    """Add a new firewall to the registry."""
    try:
        data = request.get_json()
        name = data.get('name', '').strip()
        host = data.get('host', '').strip()
        username = data.get('username', '').strip()
        password = data.get('password', '')
        notes = data.get('notes', '').strip()

        if not all([name, host, username, password]):
            return jsonify({'success': False, 'error': 'Name, host, username, and password are required'})

        # Test connection first
        try:
            client = PFSenseClient(host, username, password)
            client.test_connection()
        except Exception as e:
            return jsonify({'success': False, 'error': f'Connection test failed: {str(e)}'})

        # Register the firewall
        profile = firewall_registry.add_firewall(name, host, notes)

        # Initialize settings for this firewall
        config_file = firewall_registry.get_config_file(profile.id)
        settings_manager = SettingsManager(str(config_file))
        enable_monitoring = data.get('enable_monitoring', False)
        settings = Settings(
            pfsense_host=host,
            pfsense_username=username,
            pfsense_password=password,
            enforcement_enabled=False,
            config_monitoring_enabled=enable_monitoring,
            scan_frequency_seconds=60,
            enforcement_frequency_seconds=300,
            baseline_id="latest"
        )
        settings_manager.save_settings(settings)

        # Baseline + monitoring: create engine once, capture baseline FIRST,
        # then start monitoring. Monitoring needs a baseline to diff against.
        capture_baseline = data.get('capture_baseline', False)
        if capture_baseline or enable_monitoring:
            try:
                from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager
                from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger
                from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine as ME
                from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient

                PFSenseSSHClient.clear_cooldown()

                fw_settings = SettingsManager(str(config_file)).load_settings()
                pf_client = PFSenseClient(
                    fw_settings.pfsense_host,
                    fw_settings.pfsense_username,
                    fw_settings.pfsense_password,
                )
                cfg_mgr = ConfigurationManager(str(firewall_registry.get_baseline_dir(profile.id)))
                chg_log = ChangeLogger(str(firewall_registry.get_log_file(profile.id)))
                engine = ME(pf_client, cfg_mgr, fw_settings, chg_log)

                tq = app.config.get('task_queue')
                if tq:
                    engine.set_task_queue(tq, profile.id)

                # Step 1: Capture baseline synchronously BEFORE monitoring
                if capture_baseline:
                    try:
                        engine.capture_baseline()
                    except Exception:
                        pass  # Non-fatal

                # Step 2: Start monitoring AFTER baseline exists
                if enable_monitoring:
                    with _fw_engines_lock:
                        _fw_engines[profile.id] = engine
                        _fw_engine_failures.pop(profile.id, None)
                    engine.start_monitoring()
            except Exception:
                pass  # Non-fatal — firewall is still added

        # Wake the health check scheduler so it picks up the new firewall immediately
        try:
            health_check_scheduler.notify()
        except Exception:
            pass

        return jsonify({'success': True, 'firewall_id': profile.id})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/firewalls/<fw_id>/update', methods=['POST'])
@login_required
@role_required('admin')
def update_firewall_profile(fw_id):
    """Update firewall display name and notes."""
    try:
        data = request.get_json()
        result = firewall_registry.update_firewall(
            fw_id,
            name=data.get('name', ''),
            notes=data.get('notes', '')
        )
        if result:
            return jsonify({'success': True})
        return jsonify({'success': False, 'error': 'Firewall not found'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/firewalls/<fw_id>/remove', methods=['POST'])
@login_required
@role_required('admin')
def remove_firewall(fw_id):
    """Remove a firewall from the registry."""
    try:
        reset_fw_engine(fw_id)
        if firewall_registry.remove_firewall(fw_id):
            return jsonify({'success': True})
        return jsonify({'success': False, 'error': 'Firewall not found'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Global Settings (simple key-value store)
# ============================================

_GLOBAL_SETTINGS_FILE = DEFAULT_CONFIG_DIR / 'global_settings.json'

def _load_global_settings():
    """Load global settings from a simple JSON file."""
    import json as _json
    try:
        if _GLOBAL_SETTINGS_FILE.exists():
            with open(_GLOBAL_SETTINGS_FILE, 'r') as f:
                return _json.load(f)
    except Exception:
        pass
    return {}

def _save_global_settings(data):
    """Save global settings to a simple JSON file."""
    import json as _json
    _GLOBAL_SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_GLOBAL_SETTINGS_FILE, 'w') as f:
        _json.dump(data, f, indent=2)


@app.route('/api/global-settings', methods=['GET'])
@login_required
def get_global_settings():
    """Return global application settings."""
    settings = _load_global_settings()
    # Ensure central_baseline_sound_enabled has a default value
    settings.setdefault('central_baseline_sound_enabled', True)
    return jsonify(settings)


@app.route('/api/global-settings', methods=['POST'])
@login_required
@role_required('admin')
def update_global_settings():
    """Update global application settings (merges with existing)."""
    data = request.get_json(silent=True) or {}
    current = _load_global_settings()
    current.update(data)
    # Ensure central_baseline_sound_enabled has a default value
    current.setdefault('central_baseline_sound_enabled', True)
    _save_global_settings(current)
    return jsonify({'success': True, **current})


@app.route('/api/welcome-dismiss', methods=['POST'])
@login_required
@role_required('admin')
def dismiss_welcome():
    """Mark the welcome banner as dismissed for this installation."""
    current = _load_global_settings()
    current['welcome_dismissed'] = True
    _save_global_settings(current)
    return jsonify({'success': True})


# ══════════════════════════════════════════════════════════════════════
# Bulk Operations — delegates to the per-firewall route functions so
# the code path is identical to clicking buttons on individual dashboards.
# ══════════════════════════════════════════════════════════════════════

def _parse_fw_response(resp):
    """Parse a Flask route function return value into (data_dict, status_code)."""
    if isinstance(resp, tuple):
        return resp[0].get_json(), resp[1]
    return resp.get_json(), resp.status_code


@app.route('/api/bulk/monitoring/start', methods=['POST'])
@login_required
@role_required('admin')
def bulk_start_monitoring():
    """Start monitoring on all registered firewalls."""
    from dcm_pfsense_apt_manager.web.fw_routes import fw_start_monitoring

    firewalls = firewall_registry.list_firewalls()
    results = {'started': 0, 'failed': 0, 'errors': []}
    for fw in firewalls:
        fw_id = fw.id
        try:
            data, code = _parse_fw_response(fw_start_monitoring(fw_id))
            if code < 400 and data.get('success', True):
                results['started'] += 1
            else:
                results['failed'] += 1
                results['errors'].append({'fw_id': fw_id, 'error': data.get('error', 'Unknown')})
        except Exception as e:
            results['failed'] += 1
            results['errors'].append({'fw_id': fw_id, 'error': str(e)})

    return jsonify({'success': True, **results})


@app.route('/api/bulk/monitoring/stop', methods=['POST'])
@login_required
@role_required('admin')
def bulk_stop_monitoring():
    """Stop monitoring on all registered firewalls."""
    from dcm_pfsense_apt_manager.web.fw_routes import fw_stop_monitoring

    firewalls = firewall_registry.list_firewalls()
    results = {'stopped': 0, 'failed': 0, 'errors': []}
    for fw in firewalls:
        fw_id = fw.id
        try:
            data, code = _parse_fw_response(fw_stop_monitoring(fw_id))
            if code < 400 and data.get('success', True):
                results['stopped'] += 1
            else:
                results['failed'] += 1
                results['errors'].append({'fw_id': fw_id, 'error': data.get('error', 'Unknown')})
        except Exception as e:
            results['failed'] += 1
            results['errors'].append({'fw_id': fw_id, 'error': str(e)})

    return jsonify({'success': True, **results})


@app.route('/api/bulk/enforcement', methods=['POST'])
@login_required
@role_required('admin')
def bulk_toggle_enforcement():
    """Enable or disable enforcement on all registered firewalls."""
    from dcm_pfsense_apt_manager.web.fw_routes import fw_toggle_enforcement

    firewalls = firewall_registry.list_firewalls()
    results = {'updated': 0, 'skipped': 0, 'failed': 0, 'errors': []}
    for fw in firewalls:
        fw_id = fw.id
        try:
            data, code = _parse_fw_response(fw_toggle_enforcement(fw_id))
            if code == 400:
                results['skipped'] += 1
            elif code < 400 and data.get('success', True):
                results['updated'] += 1
            else:
                results['failed'] += 1
                results['errors'].append({'fw_id': fw_id, 'error': data.get('error', 'Unknown')})
        except Exception as e:
            results['failed'] += 1
            results['errors'].append({'fw_id': fw_id, 'error': str(e)})

    return jsonify({'success': True, **results})


@app.route('/api/bulk/baseline/capture', methods=['POST'])
@login_required
@role_required('admin')
def bulk_capture_baseline():
    """Queue baseline capture for all registered firewalls."""
    from dcm_pfsense_apt_manager.web.fw_routes import fw_capture_baseline

    firewalls = firewall_registry.list_firewalls()
    results = {'queued': 0, 'failed': 0, 'errors': []}
    for fw in firewalls:
        fw_id = fw.id
        try:
            data, code = _parse_fw_response(fw_capture_baseline(fw_id))
            if code < 400:
                results['queued'] += 1
            else:
                results['failed'] += 1
                results['errors'].append({'fw_id': fw_id, 'error': data.get('error', 'Unknown')})
        except Exception as e:
            results['failed'] += 1
            results['errors'].append({'fw_id': fw_id, 'error': str(e)})

    return jsonify({'success': True, **results})


@app.route('/api/bulk/scan', methods=['POST'])
@login_required
@role_required('admin')
def bulk_trigger_scan():
    """Queue a scan for all registered firewalls."""
    from dcm_pfsense_apt_manager.web.fw_routes import fw_trigger_scan

    firewalls = firewall_registry.list_firewalls()
    results = {'queued': 0, 'failed': 0, 'errors': []}
    for fw in firewalls:
        fw_id = fw.id
        try:
            data, code = _parse_fw_response(fw_trigger_scan(fw_id))
            if code < 400:
                results['queued'] += 1
            else:
                results['failed'] += 1
                results['errors'].append({'fw_id': fw_id, 'error': data.get('error', 'Unknown')})
        except Exception as e:
            results['failed'] += 1
            results['errors'].append({'fw_id': fw_id, 'error': str(e)})

    return jsonify({'success': True, **results})


@app.route('/api/firewalls/<fw_id>/status', methods=['GET'])
@login_required
def get_firewall_status(fw_id):
    """Rich status check for a firewall (used by central view).

    Returns monitoring state, enforcement state, baseline match, last scan
    time, and connectivity info.  Always fast — never does a live connection
    test or creates engines.  Use /api/firewalls/<fw_id>/live-check for that.
    """
    try:
        config_file = firewall_registry.get_config_file(fw_id)
        configured = config_file.exists()
        monitoring = False
        enforcement_enabled = False
        config_monitoring_enabled = False
        last_scan_time = None
        last_enforcement_time = None
        baseline_match = None  # None = unknown, True = matches, False = drift
        failure_count = 0
        scan_frequency = None
        baseline_id = None

        if configured:
            # Read settings from disk — fast, no engine creation
            try:
                settings = get_fw_settings(fw_id)
                config_monitoring_enabled = getattr(settings, 'config_monitoring_enabled', False)
                enforcement_enabled = getattr(settings, 'enforcement_enabled', False)
                scan_frequency = getattr(settings, 'scan_frequency_seconds', None)
                baseline_id = getattr(settings, 'baseline_id', None)
            except Exception:
                pass

            # Check if engine already exists — do NOT create one
            engine = _fw_engines.get(fw_id)
            if engine is not None:
                try:
                    monitoring = engine.is_running()
                    status = engine.get_status()
                    # Only use engine for runtime data, NOT for settings
                    # (settings on disk are the source of truth — they update
                    # immediately when the user toggles enforcement/monitoring)
                    last_scan_time = status.get('last_scan_time')
                    last_enforcement_time = status.get('last_enforcement_time')
                    failure_count = status.get('failure_count', 0)
                    # Prefer engine's in-memory state for baseline match
                    prev_match_dict = getattr(engine, '_previous_baseline_match', {})
                    if isinstance(prev_match_dict, dict):
                        prev_match = prev_match_dict.get(fw_id)
                        if prev_match is not None:
                            baseline_match = prev_match  # True = matches, False = drift
                except Exception:
                    pass

            # Fall back to change log if engine didn't provide baseline_match
            if baseline_match is None:
                try:
                    log_file = firewall_registry.get_log_file(fw_id)
                    change_logger_inst = ChangeLogger(str(log_file))
                    recent = change_logger_inst.get_logs()[-20:]
                    for entry in reversed(recent):
                        if getattr(entry, 'event_type', None) == 'change_detected':
                            details = getattr(entry, 'details', {}) or {}
                            has_changes = details.get('has_changes')
                            if has_changes is True:
                                baseline_match = False
                            elif has_changes is False:
                                baseline_match = True
                            if not last_scan_time and hasattr(entry, 'timestamp') and entry.timestamp:
                                last_scan_time = entry.timestamp.isoformat()
                            break
                except Exception:
                    pass

            # Resolve baseline_id to human-readable label
            try:
                config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
                baselines = config_manager.list_baselines()
                if baselines:
                    # If baseline_id matches a known baseline, use its label
                    if baseline_id and baseline_id not in (None, 'latest', 'default', ''):
                        for b in baselines:
                            if b.get('baseline_id') == baseline_id:
                                baseline_id = b.get('label') or baseline_id
                                break
                    else:
                        # Fall back to latest baseline label
                        baseline_id = baselines[0].get('label') or baselines[0].get('baseline_id', baseline_id)
            except Exception:
                pass

        return jsonify({
            'configured': configured,
            'monitoring': monitoring,
            'enforcement_enabled': enforcement_enabled,
            'config_monitoring_enabled': config_monitoring_enabled,
            'last_scan_time': last_scan_time,
            'last_enforcement_time': last_enforcement_time,
            'baseline_match': baseline_match,
            'failure_count': failure_count,
            'scan_frequency': scan_frequency,
            'baseline_id': baseline_id,
        })
    except Exception as e:
        return jsonify({
            'configured': False, 'monitoring': False,
            'enforcement_enabled': False, 'config_monitoring_enabled': False,
            'last_scan_time': None, 'last_enforcement_time': None,
            'baseline_match': None, 'failure_count': 0,
            'scan_frequency': None, 'baseline_id': None,
        })


@app.route('/api/firewalls/<fw_id>/live-check', methods=['GET'])
@login_required
def get_firewall_live_check(fw_id):
    """Live connection test for a single firewall.

    This is the slow endpoint — it actually calls test_connection().
    Only used by the frontend when the Live Status Check toggle is on.
    """
    try:
        engine = get_fw_engine(fw_id)
        engine.pfsense_client.test_connection()
        return jsonify({'connected': True})
    except Exception as e:
        return jsonify({'connected': False, 'error': str(e)})


# ============================================
# Firewall-Scoped Routes (prefix: /fw/<fw_id>)
# ============================================

@app.route('/fw/<fw_id>/')
@login_required
def fw_dashboard(fw_id):
    """Dashboard showing current monitoring status for a specific firewall."""
    config_file = firewall_registry.get_config_file(fw_id)
    if not config_file.exists():
        flash('Firewall not initialized. Please configure the connection in Settings.', 'warning')
        return redirect(url_for('fw_settings_page', fw_id=fw_id))

    # Generate CSRF token for terminal endpoints
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    csrf_token = session['csrf_token']

    # Load settings and compute SSH/host state BEFORE engine creation so
    # the SSH Terminal and Web Interface buttons work even when the engine
    # can't connect to pfSense.
    settings = None
    has_ssh_credentials = False
    has_host = False
    ssh_keep_alive = False
    fw_host = ''
    fw_name = ''
    try:
        settings = get_fw_settings(fw_id)
        has_ssh_credentials = bool(
            settings.ssh_username
            and (settings.ssh_password or settings.ssh_private_key)
        )
        fw_profile = firewall_registry.get_firewall(fw_id)
        fw_host = (fw_profile.host if fw_profile and fw_profile.host else '') or settings.pfsense_host
        fw_name = fw_profile.name if fw_profile and fw_profile.name else ''
        has_host = bool(fw_host)
        ssh_keep_alive = settings.ssh_keep_alive
    except Exception:
        pass

    try:
        engine = get_fw_engine(fw_id)
        status = engine.get_status()

        change_logger = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))
        recent_logs = change_logger.get_logs()[-10:]

        return render_template(
            'dashboard.html',
            settings=settings,
            status=status,
            recent_logs=recent_logs,
            firewall_id=fw_id,
            has_ssh_credentials=has_ssh_credentials,
            has_host=has_host,
            ssh_keep_alive=ssh_keep_alive,
            csrf_token=csrf_token,
            fw_host=fw_host,
            fw_name=fw_name
        )
    except Exception as e:
        flash(f'Error loading dashboard: {str(e)}', 'danger')
        return render_template(
            'dashboard.html',
            settings=settings,
            status=None,
            recent_logs=[],
            firewall_id=fw_id,
            has_ssh_credentials=has_ssh_credentials,
            has_host=has_host,
            ssh_keep_alive=ssh_keep_alive,
            csrf_token=csrf_token,
            fw_host=fw_host,
            fw_name=fw_name
        )


@app.route('/fw/<fw_id>/baseline')
@login_required
def fw_baseline_management(fw_id):
    """Baseline management page for a specific firewall."""
    try:
        config_manager = ConfigurationManager(str(firewall_registry.get_baseline_dir(fw_id)))
        baselines = config_manager.list_baselines()
        settings = get_fw_settings(fw_id)
        current_id = settings.baseline_id
        # Resolve "latest" to the actual latest baseline UUID
        if current_id in (None, 'latest', 'default', ''):
            try:
                latest_file = Path(firewall_registry.get_baseline_dir(fw_id)) / 'latest.txt'
                if latest_file.exists():
                    current_id = latest_file.read_text().strip()
            except Exception:
                if baselines:
                    current_id = baselines[0].get('baseline_id')
        return render_template('baseline.html', baselines=baselines, current_baseline_id=current_id)
    except Exception as e:
        flash(f'Error loading baselines: {str(e)}', 'danger')
        return render_template('baseline.html', baselines=[], current_baseline_id=None)


@app.route('/fw/<fw_id>/logs')
@login_required
def fw_view_logs(fw_id):
    """Logs viewing page for a specific firewall."""
    try:
        filter_type = request.args.get('filter_type')
        limit = int(request.args.get('limit', 100))
        change_logger = ChangeLogger(str(firewall_registry.get_log_file(fw_id)))
        logs = change_logger.get_logs(filter_type=filter_type)
        logs = logs[-limit:]
        logs.reverse()
        return render_template('logs.html', logs=logs, filter_type=filter_type)
    except Exception as e:
        flash(f'Error loading logs: {str(e)}', 'danger')
        return render_template('logs.html', logs=[], filter_type=None)


@app.route('/fw/<fw_id>/sessions-audit')
@login_required
def fw_sessions_audit_page(fw_id):
    """Session audit log page for a specific firewall."""
    try:
        return render_template('sessions_audit.html')
    except Exception as e:
        flash(f'Error loading session audit page: {str(e)}', 'danger')
        return redirect(url_for('fw_dashboard', fw_id=fw_id))


@app.route('/fw/<fw_id>/diff-viewer')
@login_required
def fw_diff_viewer(fw_id):
    """Render the diff viewer page for a specific firewall."""
    return render_template('diff_viewer.html')


@app.route('/fw/<fw_id>/hardening')
@login_required
def fw_hardening_page(fw_id):
    """APT Hardening page for a specific firewall."""
    return render_template('hardening.html')



# Legacy routes (redirect to firewalls page or first firewall)
@app.route('/baseline')
@login_required
def baseline_management():
    """Legacy baseline route - redirect to firewalls page."""
    firewalls = firewall_registry.list_firewalls()
    if len(firewalls) == 1:
        return redirect(url_for('fw_baseline_management', fw_id=firewalls[0].id))
    return redirect(url_for('firewalls_page'))


@app.route('/logs')
@login_required
def view_logs():
    """Legacy logs route."""
    firewalls = firewall_registry.list_firewalls()
    if len(firewalls) == 1:
        return redirect(url_for('fw_view_logs', fw_id=firewalls[0].id))
    return redirect(url_for('firewalls_page'))


@app.route('/sessions-audit')
@login_required
def sessions_audit_page():
    """Legacy session audit route."""
    firewalls = firewall_registry.list_firewalls()
    if len(firewalls) == 1:
        return redirect(url_for('fw_sessions_audit_page', fw_id=firewalls[0].id))
    return redirect(url_for('firewalls_page'))



@app.route('/init', methods=['GET', 'POST'])
@login_required
def initialize():
    """Legacy init route - redirect to firewalls page for adding a new firewall."""
    return redirect(url_for('firewalls_page'))


@app.route('/settings', methods=['GET', 'POST'])
@login_required
def central_settings_page():
    """Central settings page for concurrency and health check settings."""
    return render_template('central_settings.html')


@app.route('/settings/connection', methods=['POST'])
@login_required
@role_required('admin')
def update_pfsense_connection():
    """Legacy connection update - redirect."""
    firewalls = firewall_registry.list_firewalls()
    if len(firewalls) == 1:
        return redirect(url_for('fw.fw_update_pfsense_connection', fw_id=firewalls[0].id), code=307)
    return redirect(url_for('firewalls_page'))


@app.route('/api/test-pfsense', methods=['POST'])
@login_required
@role_required('admin')
def test_pfsense_connection():
    """Test PFSense web connection."""
    try:
        settings = get_settings()
        
        host = request.json.get('host', settings.pfsense_host).strip()
        username = request.json.get('username', settings.pfsense_username).strip()
        password = request.json.get('password', '')
        
        # Use existing password if not provided
        if not password:
            password = settings.pfsense_password
        
        if not host or not username or not password:
            return jsonify({'success': False, 'error': 'Host, username, and password are required'}), 400
        
        # Test connection
        client = PFSenseClient(host, username, password)
        client.test_connection()
        
        return jsonify({
            'success': True,
            'message': 'PFSense connection successful!'
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 200


# API Endpoints

@app.route('/api/scan', methods=['POST'])
@login_required
@role_required('admin')
def trigger_scan():
    """Trigger a manual configuration scan (non-blocking).

    Submits a SCAN task to the TaskQueue and returns immediately with the
    task ID and a ``pending`` status.
    """
    from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError
    try:
        # Use the first registered firewall as the default target
        firewalls = firewall_registry.list_firewalls()
        fw_id = firewalls[0].id if firewalls else 'default'
        task = task_queue.submit(TaskType.SCAN, fw_id)
        return jsonify({
            'task_id': task.id,
            'status': task.status.value,
        })
    except QueueFullError:
        return jsonify({'error': 'queue_full', 'queue_size': task_queue._max_size}), 429
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/diff')
@login_required
def get_config_diff():
    """Get the raw diff between baseline and current configuration."""
    import difflib
    import re
    
    try:
        settings = get_settings()
        
        # Get current configuration
        pfsense_client = PFSenseClient(
            settings.pfsense_host,
            settings.pfsense_username,
            settings.pfsense_password
        )
        current_config = pfsense_client.get_config()
        
        # Load baseline
        config_manager = ConfigurationManager(str(DEFAULT_BASELINE_DIR))
        baseline_config = config_manager.load_baseline(settings.baseline_id)
        
        # Get raw XML
        baseline_xml = baseline_config.get('_raw_xml', '')
        current_xml = current_config.get('_raw_xml', '')
        
        if not baseline_xml or not current_xml:
            return jsonify({
                'success': False,
                'error': 'Raw XML not available for comparison'
            })
        
        # Function to normalize XML for comparison
        def normalize_xml_line(line: str) -> str:
            line = re.sub(r'<time>\d+</time>', '<time>TIMESTAMP</time>', line)
            line = re.sub(r'<updated>\d+</updated>', '<updated>TIMESTAMP</updated>', line)
            line = re.sub(r'<created>\d+</created>', '<created>TIMESTAMP</created>', line)
            line = re.sub(r'<lastmod>\d+</lastmod>', '<lastmod>TIMESTAMP</lastmod>', line)
            return line.strip()
        
        # Process baseline lines
        baseline_lines = []
        in_revision = False
        for line in baseline_xml.split('\n'):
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
            baseline_lines.append(normalize_xml_line(line))
        
        # Process current lines
        current_lines = []
        in_revision = False
        for line in current_xml.split('\n'):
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
            current_lines.append(normalize_xml_line(line))
        
        # Generate unified diff
        diff = list(difflib.unified_diff(
            baseline_lines,
            current_lines,
            fromfile='Baseline Configuration',
            tofile='Current Configuration',
            lineterm=''
        ))
        
        # Also generate side-by-side data
        differ = difflib.Differ()
        detailed_diff = list(differ.compare(baseline_lines, current_lines))
        
        # Count changes
        added = [l for l in detailed_diff if l.startswith('+ ')]
        removed = [l for l in detailed_diff if l.startswith('- ')]
        
        # Categorize changes for summary
        changes_summary = {
            'firewall_rules': [],
            'users': [],
            'interfaces': [],
            'nat': [],
            'system': [],
            'other': []
        }
        
        for line in added + removed:
            line_content = line[2:]
            line_lower = line_content.lower()
            change_type = 'added' if line.startswith('+') else 'removed'
            
            if '<rule>' in line_lower or ('<descr>' in line_lower and 'rule' in ''.join(detailed_diff).lower()):
                changes_summary['firewall_rules'].append({'type': change_type, 'content': line_content[:100]})
            elif '<user>' in line_lower or '<name>' in line_lower:
                changes_summary['users'].append({'type': change_type, 'content': line_content[:100]})
            elif '<interface' in line_lower or '<wan>' in line_lower or '<lan>' in line_lower:
                changes_summary['interfaces'].append({'type': change_type, 'content': line_content[:100]})
            elif '<nat>' in line_lower:
                changes_summary['nat'].append({'type': change_type, 'content': line_content[:100]})
            elif '<system>' in line_lower or '<ssh>' in line_lower or '<hostname>' in line_lower:
                changes_summary['system'].append({'type': change_type, 'content': line_content[:100]})
            elif len(line_content.strip()) > 3:
                changes_summary['other'].append({'type': change_type, 'content': line_content[:100]})
        
        return jsonify({
            'success': True,
            'has_changes': len(added) > 0 or len(removed) > 0,
            'added_count': len(added),
            'removed_count': len(removed),
            'unified_diff': diff,
            'baseline_lines': baseline_lines,
            'current_lines': current_lines,
            'changes_summary': changes_summary
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/diff-viewer')
@login_required
def diff_viewer():
    """Render the diff viewer page."""
    return render_template('diff_viewer.html')


@app.route('/api/enforce', methods=['POST'])
@login_required
@role_required('admin')
def trigger_enforcement():
    """Trigger manual enforcement (non-blocking).

    Submits an ENFORCEMENT task to the TaskQueue and returns immediately
    with the task ID and a ``pending`` status.
    """
    from dcm_pfsense_apt_manager.core.task_queue import TaskType, QueueFullError
    try:
        firewalls = firewall_registry.list_firewalls()
        fw_id = firewalls[0].id if firewalls else 'default'
        task = task_queue.submit(TaskType.ENFORCEMENT, fw_id)
        return jsonify({
            'task_id': task.id,
            'status': task.status.value,
        })
    except QueueFullError:
        return jsonify({'error': 'queue_full', 'queue_size': task_queue._max_size}), 429
    except Exception as e:
        return jsonify({'success': False, 'error': str(e), 'console_output': [f'✗ ERROR: {str(e)}']}), 500


@app.route('/api/enforce/stream', methods=['GET'])
@login_required
@role_required('admin')
def trigger_enforcement_stream():
    """Trigger enforcement with Server-Sent Events for live output."""
    import queue
    import threading
    import json
    import time
    
    # Get baseline_id from query parameter (optional)
    selected_baseline_id = request.args.get('baseline_id', None)
    
    def generate():
        message_queue = queue.Queue()
        result_holder = {'result': None}
        
        def progress_callback(message):
            """Callback to send progress updates."""
            message_queue.put(message)
        
        def run_enforcement():
            """Run enforcement in background thread."""
            try:
                settings = get_settings()
                
                # Use selected baseline or default from settings
                baseline_id = selected_baseline_id if selected_baseline_id else settings.baseline_id
                
                # Load baseline
                config_manager = ConfigurationManager(str(DEFAULT_BASELINE_DIR))
                baseline_config = config_manager.load_baseline(baseline_id)
                
                message_queue.put(f"Using baseline: {baseline_id[:16]}...")
                
                # Get raw XML
                if '_raw_xml' in baseline_config:
                    config_xml = baseline_config['_raw_xml'].encode('utf-8')
                else:
                    pfsense_client = PFSenseClient(
                        settings.pfsense_host,
                        settings.pfsense_username,
                        settings.pfsense_password
                    )
                    config_xml = pfsense_client._dict_to_pfsense_xml(baseline_config)
                
                if settings.enforcement_method == 'ssh':
                    from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient
                    
                    ssh_username = settings.ssh_username if settings.ssh_username else settings.pfsense_username
                    ssh_password = settings.ssh_password if settings.ssh_password else settings.pfsense_password
                    ssh_auth_method = settings.ssh_auth_method or 'password'
                    ssh_private_key = settings.ssh_private_key if ssh_auth_method == 'key' else None
                    
                    # Try to reuse the monitoring engine's persistent SSH client
                    ssh_client = None
                    try:
                        if monitoring_engine is not None:
                            # Force engine to see latest credentials
                            monitoring_engine.settings = settings
                            ssh_client = monitoring_engine._get_ssh_client()
                    except Exception as e:
                        logger.debug(f"Engine SSH client unavailable: {e}")
                        ssh_client = None
                    
                    # Fallback: create a fresh SSH client with current credentials
                    if ssh_client is None:
                        ssh_client = PFSenseSSHClient(
                            host=settings.pfsense_host,
                            username=ssh_username,
                            password=ssh_password if ssh_auth_method == 'password' else None,
                            port=settings.ssh_port or 22,
                            auth_method=ssh_auth_method,
                            private_key=ssh_private_key
                        )
                    
                    success, msg, console_output = ssh_client.restore_config(
                        config_xml, 
                        progress_callback=progress_callback,
                        use_sudo=getattr(settings, 'ssh_sudo_enabled', False),
                        legacy_reload=getattr(settings, 'ssh_legacy_reload', False)
                    )
                    
                    # Add verification step
                    message_queue.put("")
                    message_queue.put("Verifying restoration...")
                    time.sleep(3)
                    
                    try:
                        # Use existing engine if available, don't create one (could hang)
                        if monitoring_engine is not None:
                            monitoring_engine.settings = settings
                            scan_result = monitoring_engine.perform_scan()
                            if scan_result.success and scan_result.diff and not scan_result.diff.has_changes:
                                message_queue.put("✓ Verification passed - configuration matches baseline")
                            else:
                                message_queue.put("⚠ Verification: check logs for details")
                        else:
                            message_queue.put("⚠ Skipped verification (monitoring engine not running)")
                    except Exception as ve:
                        message_queue.put(f"⚠ Could not verify restoration: {str(ve)[:60]}")
                    
                    result_holder['result'] = {'success': success, 'message': msg, 'baseline_id': baseline_id}
                else:
                    # For non-SSH methods, just run normally
                    message_queue.put(f"Using {settings.enforcement_method} method...")
                    engine = get_monitoring_engine()
                    result = engine.enforce_baseline()
                    
                    for line in (result.console_output or []):
                        message_queue.put(line)
                    
                    result_holder['result'] = {'success': result.success, 'message': result.error or 'Complete', 'baseline_id': baseline_id}
                
            except Exception as e:
                message_queue.put(f"✗ ERROR: {str(e)}")
                result_holder['result'] = {'success': False, 'message': str(e), 'baseline_id': None}
            finally:
                message_queue.put(None)  # Signal completion
        
        # Start enforcement in background
        thread = threading.Thread(target=run_enforcement)
        thread.start()
        
        # Stream messages as they come
        while True:
            try:
                message = message_queue.get(timeout=120)
                if message is None:
                    # Send final result
                    result = result_holder.get('result', {'success': False, 'message': 'Unknown', 'baseline_id': None})
                    
                    # Log manual enforcement
                    try:
                        change_logger = ChangeLogger(str(DEFAULT_LOG_FILE))
                        change_logger.log_enforcement({
                            'success': result['success'],
                            'components': ['all'] if result['success'] else [],
                            'error': result['message'] if not result['success'] else None,
                            'method': 'manual_stream',
                            'baseline_id': result.get('baseline_id', 'unknown')
                        })
                    except:
                        pass
                    
                    yield f"data: {json.dumps({'type': 'complete', 'success': result['success'], 'message': result['message']})}\n\n"
                    break
                else:
                    yield f"data: {json.dumps({'type': 'progress', 'message': message})}\n\n"
            except queue.Empty:
                yield f"data: {json.dumps({'type': 'keepalive'})}\n\n"
        
        thread.join(timeout=5)
    
    return Response(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        }
    )


@app.route('/api/status', methods=['GET'])
@login_required
def get_status():
    """Get current monitoring and enforcement status.
    
    Returns:
    - monitoring_enabled: Whether config monitoring is enabled
    - enforcement_enabled: Whether enforcement is enabled
    - can_enable_enforcement: Whether enforcement CAN be enabled (requires monitoring)
    - enforcement_disabled_reason: Why enforcement can't be enabled (if applicable)
    - session_monitor_enabled: Whether session monitoring is enabled
    """
    try:
        settings = get_settings()
        engine = get_monitoring_engine()
        status = engine.get_status()
        
        # Add enforcement status
        status['enforcement_enabled'] = settings.enforcement_enabled
        status['config_monitoring_enabled'] = settings.config_monitoring_enabled
        status['session_monitor_enabled'] = getattr(settings, 'session_monitor_enabled', False)
        
        # Determine if enforcement can be enabled
        if settings.config_monitoring_enabled:
            status['can_enable_enforcement'] = True
            status['enforcement_disabled_reason'] = None
        else:
            status['can_enable_enforcement'] = False
            status['enforcement_disabled_reason'] = 'Monitoring must be enabled first'
        
        return jsonify(status)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/reset', methods=['POST'])
@login_required
@role_required('admin')
def reset_application():
    """Reset application - delete all data (config, baselines, logs)."""
    try:
        global monitoring_engine
        
        # Stop monitoring if running
        if monitoring_engine:
            try:
                monitoring_engine.stop_monitoring()
            except:
                pass
            monitoring_engine = None
        
        # Delete all data files
        import shutil
        
        # Delete config file
        if DEFAULT_CONFIG_FILE.exists():
            DEFAULT_CONFIG_FILE.unlink()
        
        # Delete baselines directory
        if DEFAULT_BASELINE_DIR.exists():
            shutil.rmtree(DEFAULT_BASELINE_DIR)
        
        # Delete log file
        if DEFAULT_LOG_FILE.exists():
            DEFAULT_LOG_FILE.unlink()
        
        # Delete encryption key
        encryption_key_file = DEFAULT_CONFIG_DIR / '.encryption_key'
        if encryption_key_file.exists():
            encryption_key_file.unlink()
        
        return jsonify({
            'success': True,
            'message': 'Application reset successfully. All data has been deleted.'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/factory-reset', methods=['POST'])
@login_required
@role_required('admin')
def factory_reset():
    """Factory reset — wipe all files in the config volume and data directory."""
    import shutil

    try:
        global monitoring_engine

        # Stop monitoring if running
        if monitoring_engine:
            try:
                monitoring_engine.stop_monitoring()
            except Exception:
                pass
            monitoring_engine = None

        # Stop all per-firewall engines
        with _fw_engines_lock:
            for fw_id, engine in list(_fw_engines.items()):
                try:
                    if engine:
                        engine.stop_monitoring()
                except Exception:
                    pass
            _fw_engines.clear()
            _fw_engine_failures.clear()

        # Stop health check scheduler
        try:
            health_check_scheduler.stop()
        except Exception:
            pass

        # Clear health check cache
        try:
            with health_check_cache._lock:
                health_check_cache._results.clear()
                health_check_cache._cooldowns.clear()
        except Exception:
            pass

        # Clear task queue (in-memory + persistence file)
        try:
            task_queue.clear_all()
        except Exception:
            pass

        # Shut down engine cache
        try:
            engine_cache.shutdown_all()
        except Exception:
            pass

        # Wipe the data directory (DCM_DATA_DIR / /data)
        if DEFAULT_CONFIG_DIR.exists():
            for child in DEFAULT_CONFIG_DIR.iterdir():
                try:
                    if child.is_dir():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                except Exception:
                    pass

        # Wipe the /app/config volume mount
        config_vol = Path('/app/config')
        if config_vol.exists() and config_vol.is_dir():
            for child in config_vol.iterdir():
                try:
                    if child.is_dir():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                except Exception:
                    pass

        # Wipe the /app/logs volume mount
        logs_vol = Path('/app/logs')
        if logs_vol.exists() and logs_vol.is_dir():
            for child in logs_vol.iterdir():
                try:
                    if child.is_dir():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                except Exception:
                    pass

        # Reinitialize UserStore so it bootstraps with default admin/admin
        store_path = os.path.join('config', 'users.json')
        fresh_store = UserStore(store_path)
        app.config['user_store'] = fresh_store

        # Clear the session so the user is logged out
        from flask import session as flask_session
        flask_session.clear()

        # Schedule a process exit after a short delay so the HTTP response
        # flushes first. Docker's restart policy (unless-stopped) will
        # restart the container with a completely clean in-memory state.
        import threading as _threading
        def _exit_after_delay():
            import time, os as _os
            time.sleep(1)
            logger.info("Factory reset complete — exiting process for container restart")
            _os._exit(0)
        _threading.Thread(target=_exit_after_delay, daemon=True).start()

        return jsonify({
            'success': True,
            'message': 'Factory reset complete. Container will restart.'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/recent-activity', methods=['GET'])
@login_required
def get_recent_activity():
    """Get recent activity for dashboard refresh.
    
    Works independently of monitoring status - shows historical logs.
    """
    try:
        change_logger = ChangeLogger(str(DEFAULT_LOG_FILE))
        recent_logs = change_logger.get_logs()[-10:]
        
        logger.debug(f"Recent activity: found {len(recent_logs)} logs")
        
        # Check if there's a NEW change detected (not just existing drift)
        # Only play sound if the previous scan showed no changes but this one does
        has_new_change = False
        if len(recent_logs) >= 2:
            # Look for the last two change_detected logs
            change_logs = [log for log in recent_logs if log.event_type == 'change_detected']
            if len(change_logs) >= 2:
                # If the latest has changes but the previous one didn't, it's a NEW change
                latest = change_logs[-1]
                previous = change_logs[-2]
                if latest.details.get('has_changes') and not previous.details.get('has_changes'):
                    has_new_change = True
            elif len(change_logs) == 1:
                # Only one change log - if it has changes, it's new
                if change_logs[0].details.get('has_changes'):
                    has_new_change = True
        
        # Render the activity HTML
        from flask import render_template_string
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
        
        # Get baseline status
        baseline_status = 'unknown'
        baseline_icon = 'question-circle'
        baseline_color = 'secondary'
        baseline_text = 'UNKNOWN'
        
        if recent_logs:
            # Find the last change_detected log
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
        
        # Get last scan time - try to get from engine, but don't fail if it's not available
        last_scan_time = 'Never'
        try:
            engine = get_monitoring_engine()
            if engine:
                status = engine.get_status()
                last_scan_time = status.get('last_scan_time', 'Never')
                if last_scan_time and last_scan_time != 'Never':
                    last_scan_time = last_scan_time[:19]  # Format: YYYY-MM-DDTHH:MM:SS
        except Exception as e:
            logger.debug(f"Could not get engine status: {e}")
            # Fall back to getting from logs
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
        logger.error(f"Error in get_recent_activity: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/update-credentials', methods=['POST'])
@login_required
@role_required('admin')
def update_credentials():
    """Update web interface credentials."""
    try:
        global users
        
        new_username = request.json.get('username', '').strip()
        new_password = request.json.get('password', '')
        
        if not new_username or not new_password:
            return jsonify({'success': False, 'error': 'Username and password are required'}), 400
        
        if len(new_password) < 6:
            return jsonify({'success': False, 'error': 'Password must be at least 6 characters'}), 400
        
        # Generate password hash
        password_hash = generate_password_hash(new_password)
        
        # Update users dictionary
        users.clear()
        users[new_username] = password_hash
        
        # Save to file for persistence
        save_web_credentials(new_username, password_hash)
        
        return jsonify({
            'success': True,
            'message': 'Credentials updated successfully. Please log in again with new credentials.'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/test-ssh', methods=['POST'])
@login_required
@role_required('admin')
def test_ssh_connection():
    """Test SSH connection to PFSense."""
    try:
        from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient, SSHConnectionError
        
        settings = get_settings()
        
        username = request.json.get('username', '').strip()
        password = request.json.get('password', '')
        port = request.json.get('port', 22)
        auth_method = request.json.get('auth_method', 'password')
        private_key = request.json.get('private_key', '')
        
        # Use existing credentials if not provided
        if not password and auth_method == 'password':
            password = settings.ssh_password
        if not private_key and auth_method == 'key':
            private_key = settings.ssh_private_key
        
        if not username:
            return jsonify({'success': False, 'error': 'SSH username is required'}), 400
        
        if auth_method == 'password' and not password:
            return jsonify({'success': False, 'error': 'SSH password is required'}), 400
        
        if auth_method == 'key' and not private_key:
            return jsonify({'success': False, 'error': 'SSH private key is required'}), 400
        
        # Test connection
        ssh_client = PFSenseSSHClient(
            host=settings.pfsense_host,
            username=username,
            password=password if auth_method == 'password' else None,
            port=port,
            auth_method=auth_method,
            private_key=private_key if auth_method == 'key' else None
        )
        
        success = ssh_client.test_connection()
        
        return jsonify({
            'success': success,
            'message': 'SSH connection successful!'
        })
        
    except SSHConnectionError as e:
        return jsonify({'success': False, 'error': str(e)}), 200
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/test-syslog', methods=['POST'])
@login_required
@role_required('admin')
def test_syslog():
    """Send a test message to syslog server."""
    import socket
    from datetime import datetime
    
    try:
        host = request.json.get('host', '').strip()
        port = request.json.get('port', 514)
        
        if not host:
            return jsonify({'success': False, 'error': 'Syslog host is required'})
        
        # Create syslog message (RFC 5424 format)
        timestamp = datetime.now().strftime('%Y-%m-%dT%H:%M:%S')
        hostname = socket.gethostname()
        message = f"<14>1 {timestamp} {hostname} DCM-APT-Manager - - - Test message from DCM Pfsense APT Manager"
        
        # Send UDP message
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        sock.sendto(message.encode('utf-8'), (host, port))
        sock.close()
        
        return jsonify({
            'success': True,
            'message': f'Test message sent to {host}:{port}'
        })
        
    except socket.gaierror:
        return jsonify({'success': False, 'error': f'Cannot resolve hostname: {host}'})
    except socket.timeout:
        return jsonify({'success': False, 'error': 'Connection timed out'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/connectivity/http', methods=['GET'])
@login_required
def check_http_connectivity():
    """Check HTTP connectivity to PFSense (reads from HealthCheckCache)."""
    try:
        # Global endpoint uses the first registered firewall
        firewalls = firewall_registry.list_firewalls()
        if not firewalls:
            return jsonify({'success': False, 'status': 'pending', 'error': 'No firewalls registered'})

        fw_id = firewalls[0].id
        cached = health_check_cache.get(fw_id)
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
            return jsonify({'success': False, 'status': result.status, 'error': result.error or 'Could not connect via HTTP/HTTPS'})
        return jsonify({'success': False, 'status': 'pending', 'error': 'Check pending'})
    except Exception as e:
        return jsonify({'success': False, 'status': 'error', 'error': str(e)})


@app.route('/api/connectivity/ssh', methods=['GET'])
@login_required
def check_ssh_connectivity():
    """Check SSH connectivity to PFSense (reads from HealthCheckCache)."""
    try:
        firewalls = firewall_registry.list_firewalls()
        if not firewalls:
            return jsonify({'success': False, 'status': 'pending', 'error': 'No firewalls registered'})

        fw_id = firewalls[0].id
        cached = health_check_cache.get(fw_id)
        if cached and 'ssh' in cached:
            result = cached['ssh']
            if result.status == 'pending':
                return jsonify({'success': False, 'status': 'pending', 'error': 'Check pending'})
            port = result.extra.get('port', 22) if result.extra else 22
            if result.status == 'online':
                return jsonify({'success': True, 'status': 'online', 'port': port})
            return jsonify({'success': False, 'status': result.status, 'port': port, 'error': result.error or f'Port {port} not reachable'})
        return jsonify({'success': False, 'status': 'pending', 'error': 'Check pending'})
    except Exception as e:
        return jsonify({'success': False, 'status': 'error', 'error': str(e)})


# ============================================
# Shared Helper Functions (used by Blueprints)
# ============================================

def get_ssh_client():
    """Get SSH client with current settings.
    
    Reuses the monitoring engine's persistent SSH connection when available.
    Falls back to creating a standalone client if the engine isn't running.
    
    IMPORTANT: Callers that call disconnect() are safe — the persistent client
    ignores disconnect calls (it's managed by the monitoring engine lifecycle).
    Standalone clients will disconnect normally.
    """
    from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient
    from flask import g
    settings = get_settings()
    
    # Try to reuse a monitoring engine's persistent SSH client
    # Check per-firewall engine first, then global engine
    engine = None
    if hasattr(g, 'fw_engine_override') and g.fw_engine_override is not None:
        engine = g.fw_engine_override
    elif monitoring_engine is not None:
        engine = monitoring_engine
    
    if engine is not None:
        try:
            engine.settings = settings
            client = engine._get_ssh_client()
            # Wrap to prevent callers from killing the persistent connection
            client._persistent = True
            _original_disconnect = client.disconnect
            def _noop_disconnect():
                pass  # Don't disconnect persistent clients
            client.disconnect = _noop_disconnect
            return client
        except Exception as e:
            logger.debug(f"Could not reuse engine SSH client: {e}")
    
    # Fallback: create a standalone SSH client
    ssh_username = settings.ssh_username if settings.ssh_username else settings.pfsense_username
    ssh_auth_method = settings.ssh_auth_method or 'password'
    ssh_password = settings.ssh_password if settings.ssh_password else settings.pfsense_password
    ssh_private_key = settings.ssh_private_key if ssh_auth_method == 'key' else None
    
    if not ssh_username:
        raise SSHConnectionError(
            "SSH username not configured. Please configure SSH username in Settings, "
            "or ensure PFSense credentials are set."
        )
    
    if ssh_auth_method == 'password' and not ssh_password:
        raise SSHConnectionError(
            "SSH password not configured. Please configure SSH password in Settings, "
            "or ensure PFSense credentials are set."
        )
    
    if ssh_auth_method == 'key' and not ssh_private_key:
        raise SSHConnectionError(
            "SSH private key not configured. Please configure SSH private key in Settings."
        )
    
    return PFSenseSSHClient(
        host=settings.pfsense_host,
        username=ssh_username,
        password=ssh_password if ssh_auth_method == 'password' else None,
        port=settings.ssh_port or 22,
        auth_method=ssh_auth_method,
        private_key=ssh_private_key
    )


def parse_pfsense_config():
    """Parse the current PFSense config XML."""
    try:
        settings = get_settings()
        with PFSenseClient(
            settings.pfsense_host,
            settings.pfsense_username,
            settings.pfsense_password
        ) as client:
            config = client.get_config()
        return config
    except Exception as e:
        return None


# ============================================
# Active Sessions Monitoring (Shared Helpers)
# ============================================

SESSIONS_HISTORY_FILE = DEFAULT_CONFIG_DIR / 'sessions_history.json'

def _get_sessions_history_file():
    """Get the sessions history file path, respecting per-firewall context."""
    from flask import g
    if hasattr(g, 'fw_id') and g.fw_id:
        fw_dir = firewall_registry.get_firewall_dir(g.fw_id)
        fw_dir.mkdir(parents=True, exist_ok=True)
        return fw_dir / 'sessions_history.json'
    return SESSIONS_HISTORY_FILE

def _get_sessions_audit_file():
    """Get the sessions audit file path, respecting per-firewall context."""
    from flask import g
    if hasattr(g, 'fw_id') and g.fw_id:
        fw_dir = firewall_registry.get_firewall_dir(g.fw_id)
        fw_dir.mkdir(parents=True, exist_ok=True)
        return fw_dir / 'sessions_audit.json'
    return DEFAULT_CONFIG_DIR / 'sessions_audit.json'

def load_sessions_history():
    """Load session history from file."""
    try:
        history_file = _get_sessions_history_file()
        if history_file.exists():
            import json
            with open(history_file, 'r') as f:
                data = json.load(f)
                # Ensure all required keys exist
                if 'ssh' not in data:
                    data['ssh'] = []
                if 'web' not in data:
                    data['web'] = []
                if 'known_ips' not in data:
                    data['known_ips'] = []
                if 'blocked_ips' not in data:
                    data['blocked_ips'] = []
                return data
    except:
        pass
    return {'ssh': [], 'web': [], 'known_ips': [], 'blocked_ips': []}

def save_sessions_history(history):
    """Save session history to file."""
    import json
    history_file = _get_sessions_history_file()
    history_file.parent.mkdir(parents=True, exist_ok=True)
    # Limit history to 100 entries each
    history['ssh'] = history.get('ssh', [])[-100:]
    history['web'] = history.get('web', [])[-100:]
    with open(history_file, 'w') as f:
        json.dump(history, f, indent=2)



if __name__ == '__main__':
    # Ensure config directory exists
    DEFAULT_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    
    # Run the app via SocketIO
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)
