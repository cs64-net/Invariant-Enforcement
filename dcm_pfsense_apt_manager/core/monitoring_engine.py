"""
Monitoring Engine for DCM Pfsense APT Manager.

This module provides the MonitoringEngine class for orchestrating periodic
scanning, change detection, and enforcement actions.
"""

import threading
import time
import os
from typing import Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import logging

from .pfsense_client import PFSenseClient, PFSenseConnectionError
from .config_manager import ConfigurationManager, ConfigDiff
from .change_logger import ChangeLogger
from .settings_manager import Settings

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """Result of a configuration scan."""
    success: bool
    timestamp: datetime
    diff: Optional[ConfigDiff]
    error: Optional[str]


@dataclass
class EnforcementResult:
    """Result of an enforcement action."""
    success: bool
    timestamp: datetime
    components: list
    error: Optional[str]
    verification: Dict[str, Any]
    console_output: list = None  # SSH console output lines


class MonitoringEngine:
    """
    Orchestrates periodic scanning, change detection, and enforcement.
    
    This engine coordinates all monitoring activities including:
    - Periodic configuration scans
    - Change detection
    - Automatic enforcement (when enabled)
    - Logging and alerting
    """
    
    def __init__(
        self,
        pfsense_client: PFSenseClient,
        config_manager: ConfigurationManager,
        settings: Settings,
        logger_instance: ChangeLogger
    ):
        """
        Initialize Monitoring Engine.
        
        Args:
            pfsense_client: PFSense API client
            config_manager: Configuration manager
            settings: Application settings
            logger_instance: Change logger
        """
        self.pfsense_client = pfsense_client
        self.config_manager = config_manager
        self.settings = settings
        self.change_logger = logger_instance
        
        self._running = False
        self._monitor_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        
        # Track last scan and enforcement times
        self._last_scan_time: Optional[datetime] = None
        self._last_enforcement_time: Optional[datetime] = None
        
        # Lock to prevent concurrent scans
        self._scan_lock = threading.Lock()
        self._scan_in_progress = False
        
        # Exponential backoff for failures
        self._failure_count = 0
        self._max_backoff = 300  # 5 minutes max
        
        # Persistent SSH client for enforcement/session monitoring (created on demand)
        self._ssh_client = None
        self._ssh_lock = threading.Lock()
        
        # Optional task queue for logging automatic operations
        self._task_queue = None
        self._firewall_id = None
        
        # Flask app reference for accessing SocketIO (set via set_app())
        self._app = None
        
        # Track last known baseline match state per firewall
        # None = unknown/first scan, True = matches baseline, False = drift
        self._previous_baseline_match: Dict[str, Optional[bool]] = {}
        
        logger.info("Initialized MonitoringEngine")
    
    def set_task_queue(self, task_queue, firewall_id: str) -> None:
        """Attach a TaskQueue so automatic operations are logged as tasks."""
        self._task_queue = task_queue
        self._firewall_id = firewall_id

    def set_app(self, app) -> None:
        """Attach the Flask app so the engine can access SocketIO for event emission."""
        self._app = app

    def _emit_baseline_event(self, fw_id: str, fw_name: str, event_type: str) -> None:
        """Emit a baseline drift or restore event via SocketIO.

        Args:
            fw_id: Firewall identifier.
            fw_name: Firewall display name.
            event_type: Either ``'baseline_drift'`` or ``'baseline_restore'``.
        """
        try:
            socketio = None
            if self._app is not None:
                socketio = self._app.config.get('socketio')
            if socketio is None:
                logger.warning("SocketIO unavailable — cannot emit %s for firewall %s", event_type, fw_id)
                return
            payload = {
                'firewall_id': fw_id,
                'firewall_name': fw_name,
                'timestamp': datetime.utcnow().isoformat() + 'Z',
            }
            socketio.emit(event_type, payload)
            logger.info("Emitted %s event for firewall %s (%s)", event_type, fw_id, fw_name)
        except Exception as e:
            logger.warning("Failed to emit %s for firewall %s: %s", event_type, fw_id, e)


    def _log_auto_task(self, task_type_str: str, success: bool, result=None, error=None, started_at=None, task_id=None):
        """Log an automatic operation as a completed task in the queue.

        Uses ``record_completed`` so the task is inserted as already
        COMPLETED/FAILED — it is never PENDING, so the executor will
        never pick it up and re-run it.

        If *task_id* is provided the existing IN_PROGRESS task is updated
        to COMPLETED/FAILED instead of creating a new record.

        If *started_at* is provided it is forwarded to ``record_completed``
        so the task duration reflects the real wall-clock time.
        """
        if self._task_queue is None or self._firewall_id is None:
            return
        try:
            from .task_queue import TaskType, TaskStatus
            task_type = TaskType(task_type_str)
            serialised = None
            if success and result is not None:
                if hasattr(result, '__dataclass_fields__'):
                    from dataclasses import asdict
                    try:
                        serialised = asdict(result)
                    except Exception:
                        serialised = {"summary": str(result)}
                elif isinstance(result, dict):
                    serialised = result
                else:
                    serialised = {"summary": str(result)}

            if task_id is not None:
                # Update existing IN_PROGRESS task
                status = TaskStatus.COMPLETED if success else TaskStatus.FAILED
                self._task_queue.update_task(
                    task_id,
                    status=status,
                    result=serialised,
                    error=str(error) if error else None,
                )
            else:
                self._task_queue.record_completed(
                    task_type=task_type,
                    firewall_id=self._firewall_id,
                    success=success,
                    result=serialised,
                    error=str(error) if error else None,
                    started_at=started_at,
                )
        except Exception as e:
            logger.debug("Failed to log auto task: %s", e)

    def _start_auto_task(self, task_type_str: str):
        """Create an IN_PROGRESS task for an operation about to run.

        Returns the task ID so the caller can pass it to ``_log_auto_task``
        when the operation finishes.  Returns ``None`` if the queue is not
        attached.
        """
        if self._task_queue is None or self._firewall_id is None:
            return None
        try:
            from .task_queue import TaskType
            task_type = TaskType(task_type_str)
            task = self._task_queue.record_in_progress(
                task_type=task_type,
                firewall_id=self._firewall_id,
            )
            return task.id
        except Exception as e:
            logger.debug("Failed to start auto task: %s", e)
            return None

    def _get_ssh_client(self):
        """Get or create a persistent SSH client. Thread-safe with auto-reconnect."""
        from .ssh_client import PFSenseSSHClient
        
        with self._ssh_lock:
            ssh_username = self.settings.ssh_username if self.settings.ssh_username else self.settings.pfsense_username
            ssh_auth_method = self.settings.ssh_auth_method or 'password'
            ssh_password = self.settings.ssh_password if self.settings.ssh_password else self.settings.pfsense_password
            ssh_private_key = self.settings.ssh_private_key if ssh_auth_method == 'key' else None
            
            # Check if existing client credentials still match
            if self._ssh_client:
                host = self.settings.pfsense_host.replace('https://', '').replace('http://', '').rstrip('/')
                if (self._ssh_client.host != host or
                        self._ssh_client.username != ssh_username or
                        self._ssh_client.password != (ssh_password if ssh_auth_method == 'password' else None) or
                        self._ssh_client.port != (self.settings.ssh_port or 22)):
                    logger.info("SSH credentials changed, closing old connection")
                    self._ssh_client.disconnect()
                    self._ssh_client = None
            
            if self._ssh_client is None:
                if not ssh_username:
                    raise Exception("SSH username not configured. Please configure SSH or PFSense credentials.")
                if ssh_auth_method == 'password' and not ssh_password:
                    raise Exception("SSH password not configured. Please configure SSH or PFSense credentials.")
                if ssh_auth_method == 'key' and not ssh_private_key:
                    raise Exception("SSH private key not configured.")
                
                self._ssh_client = PFSenseSSHClient(
                    host=self.settings.pfsense_host,
                    username=ssh_username,
                    password=ssh_password if ssh_auth_method == 'password' else None,
                    port=self.settings.ssh_port or 22,
                    auth_method=ssh_auth_method,
                    private_key=ssh_private_key
                )
            
            # Ensure connection is alive
            self._ssh_client.ensure_connected()
            return self._ssh_client

    def start_monitoring(self) -> None:
        """
        Start the monitoring process.
        
        Launches a background thread that performs periodic scans
        according to configured frequency.
        """
        if self._running:
            logger.warning("Monitoring already running")
            return
        
        # Ensure any old thread is fully cleaned up
        if self._monitor_thread and self._monitor_thread.is_alive():
            logger.warning("Old monitoring thread still alive, waiting for it to exit...")
            self._monitor_thread.join(timeout=2)
            if self._monitor_thread.is_alive():
                logger.error("Old monitoring thread did not exit cleanly")
        
        # Reset state for fresh start
        self._running = True
        self._stop_event.clear()
        self._failure_count = 0
        
        self._monitor_thread = threading.Thread(
            target=self._monitoring_loop,
            daemon=True,
            name="MonitoringEngine"
        )
        self._monitor_thread.start()
        
        logger.info("Started monitoring")
    
    def stop_monitoring(self) -> None:
        """
        Stop the monitoring process gracefully.
        
        Signals the monitoring thread to stop and waits for it to finish.
        """
        if not self._running:
            logger.warning("Monitoring not running")
            return
        
        logger.info("Stopping monitoring...")
        self._running = False
        self._stop_event.set()
        
        if self._monitor_thread and self._monitor_thread.is_alive():
            logger.info("Waiting for monitoring thread to exit...")
            self._monitor_thread.join(timeout=5)
            
            if self._monitor_thread.is_alive():
                logger.error("Monitoring thread did not exit cleanly after timeout")
            else:
                logger.info("Monitoring thread exited cleanly")
        
        logger.info("Monitoring stopped")
        
        # Clean up persistent SSH connection
        if self._ssh_client:
            try:
                self._ssh_client.disconnect()
            except:
                pass
            self._ssh_client = None
    
    def is_running(self) -> bool:
        """
        Check if monitoring is currently running.
        
        Returns:
            True if monitoring is active and thread is alive
        """
        # Check both the flag and whether the thread is actually alive
        if not self._running:
            return False
        
        # If thread exists and is alive, we're running
        if self._monitor_thread and self._monitor_thread.is_alive():
            return True
        
        # Thread is not alive but flag says running - this is an error state
        if self._monitor_thread:
            logger.warning("Monitoring flag is True but thread is not alive - resetting state")
            self._running = False
        
        return False
    
    def perform_scan(self) -> ScanResult:
        """
        Perform a single configuration scan.
        
        Retrieves current configuration, compares with baseline,
        and logs any changes detected.
        
        Returns:
            ScanResult object with scan details
        """
        try:
            logger.info("Performing configuration scan...")
            
            # Reload settings to get latest baseline_id
            from .settings_manager import SettingsManager
            try:
                # Derive config file from the config_manager's storage path (baselines dir)
                # For multi-firewall: baselines dir is <data_dir>/firewalls/<fw_id>/baselines
                # config.json is in the parent: <data_dir>/firewalls/<fw_id>/config.json
                config_file = Path(self.config_manager.storage_path).parent / 'config.json'
                if not config_file.exists():
                    # Fallback: try the legacy global path
                    import os
                    data_dir = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
                    config_file = Path(data_dir) / 'config.json'
                if config_file.exists():
                    settings_manager = SettingsManager(str(config_file))
                    self.settings = settings_manager.load_settings()
                    logger.info(f"Reloaded settings, using baseline: {self.settings.baseline_id}")
            except Exception as e:
                logger.warning(f"Could not reload settings: {e}, using cached settings")
            
            # Check if pfSense credentials have changed and refresh client if needed
            new_host = self.settings.pfsense_host
            new_username = self.settings.pfsense_username
            new_password = self.settings.pfsense_password
            
            # Normalize host for comparison (PFSenseClient strips trailing / and adds protocol)
            normalized_new_host = new_host.rstrip('/')
            if not normalized_new_host.startswith(('http://', 'https://')):
                normalized_new_host = f'https://{normalized_new_host}'
            
            if (self.pfsense_client.host != normalized_new_host or
                    self.pfsense_client.username != new_username or
                    self.pfsense_client.password != new_password):
                logger.info("pfSense credentials changed, creating new client")
                self.pfsense_client = PFSenseClient(
                    host=new_host,
                    username=new_username,
                    password=new_password
                )
            
            # Get current configuration
            current_config = self.pfsense_client.get_config()
            
            # Load baseline
            baseline_config = self.config_manager.load_baseline(
                self.settings.baseline_id
            )
            
            # Compare configurations
            diff = self.config_manager.compare_configs(
                baseline_config,
                current_config
            )
            
            # Log the change detection
            action = "detected_changes" if diff.has_changes else "no_changes"
            self.change_logger.log_change(diff, action)
            
            # Trigger sound if changes detected and sound is enabled
            if diff.has_changes and self.settings.sound_enabled:
                self._trigger_sound('drift')
                logger.info("Drift detection sound triggered")
            
            # --- Baseline state-transition detection (for central dashboard) ---
            if self._firewall_id:
                _current_matches = not diff.has_changes
                _prev = self._previous_baseline_match.get(self._firewall_id)
                if _prev is not None and _prev != _current_matches:
                    _fw_name = self._firewall_id
                    try:
                        if self._app is not None:
                            _registry = self._app.config.get('firewall_registry')
                            if _registry:
                                _profile = _registry.get_firewall(self._firewall_id)
                                if _profile:
                                    _fw_name = _profile.name
                    except Exception:
                        pass
                    if _current_matches:
                        self._emit_baseline_event(self._firewall_id, _fw_name, 'baseline_restore')
                    else:
                        self._emit_baseline_event(self._firewall_id, _fw_name, 'baseline_drift')
                self._previous_baseline_match[self._firewall_id] = _current_matches
            
            # Update last scan time
            self._last_scan_time = datetime.utcnow()
            
            # Reset failure count on success
            self._failure_count = 0
            
            result = ScanResult(
                success=True,
                timestamp=datetime.utcnow(),
                diff=diff,
                error=None
            )
            
            logger.info(f"Scan completed: changes={diff.has_changes}")
            return result
            
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            self.change_logger.log_error(e, "Configuration scan")
            
            # Increment failure count for backoff
            self._failure_count += 1
            
            return ScanResult(
                success=False,
                timestamp=datetime.utcnow(),
                diff=None,
                error=str(e)
            )

    def capture_baseline(self, label: str = "", comment: str = "") -> dict:
        """Capture a new baseline configuration.

        Connects to pfSense, downloads the current config, saves it as a
        baseline, updates settings to point to the new baseline, and logs
        the event.

        Returns:
            dict with keys: success, baseline_id, label, error
        """
        try:
            # Generate a meaningful label if none provided
            if not label or label == "default":
                label = datetime.utcnow().strftime("%Y-%m-%d %H:%M")

            config = self.pfsense_client.get_config()
            baseline_id = self.config_manager.save_baseline(config, label, comment)

            # Update settings to point to the new baseline (in memory)
            self.settings.baseline_id = baseline_id

            # Persist baseline_id to disk so it survives restarts
            try:
                from .settings_manager import SettingsManager
                config_dir = Path(self.config_manager.storage_path).parent
                config_file = config_dir / 'config.json'
                if config_file.exists():
                    sm = SettingsManager(str(config_file))
                    sm.set('baseline_id', baseline_id)
            except Exception as persist_err:
                logger.warning(f"Could not persist baseline_id to settings: {persist_err}")

            self.change_logger.log_baseline_update(baseline_id, label)
            logger.info(f"Baseline captured: {baseline_id[:16]}... label={label}")

            return {
                "success": True,
                "baseline_id": baseline_id,
                "label": label,
                "error": None,
            }
        except Exception as e:
            logger.error(f"Baseline capture failed: {e}")
            return {
                "success": False,
                "baseline_id": None,
                "label": label,
                "error": str(e),
            }

    def enforce_baseline(self) -> EnforcementResult:
        """
        Enforce baseline configuration by reverting changes.
        
        Uses the configured enforcement method (SSH or API) to restore
        the baseline configuration to the firewall.
        
        Returns:
            EnforcementResult object with enforcement details
        """
        try:
            logger.info("Enforcing baseline configuration...")
            
            # Reload settings to get latest baseline_id and enforcement method
            from .settings_manager import SettingsManager
            try:
                config_file = Path(self.config_manager.storage_path).parent / 'config.json'
                if not config_file.exists():
                    data_dir = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
                    config_file = Path(data_dir) / 'config.json'
                if config_file.exists():
                    settings_manager = SettingsManager(str(config_file))
                    self.settings = settings_manager.load_settings()
                    logger.info(f"Reloaded settings for enforcement, using baseline: {self.settings.baseline_id}")
                    logger.info(f"Enforcement method: {self.settings.enforcement_method}")
            except Exception as e:
                logger.warning(f"Could not reload settings: {e}, using cached settings")
            
            # Load baseline
            baseline_config = self.config_manager.load_baseline(
                self.settings.baseline_id
            )
            
            # Get raw XML for restoration
            if '_raw_xml' in baseline_config:
                config_xml = baseline_config['_raw_xml'].encode('utf-8')
            else:
                # Convert dict to XML if raw not available
                config_xml = self.pfsense_client._dict_to_pfsense_xml(baseline_config)
            
            # Restore configuration using configured method
            success = False
            error_msg = None
            console_output = []
            
            if self.settings.enforcement_method == 'web':
                # Use Web Interface method (default)
                console_output.append("Using Web Interface method...")
                success = self.pfsense_client.restore_config(baseline_config)
                if success:
                    console_output.append("✓ Configuration restored via web interface")
                else:
                    console_output.append("✗ Web interface restoration failed")
                
            elif self.settings.enforcement_method == 'ssh':
                # Use persistent SSH client (reuses connection, auto-reconnects)
                ssh_client = self._get_ssh_client()
                
                success, error_msg, console_output = ssh_client.restore_config(
                    config_xml, use_sudo=self.settings.ssh_sudo_enabled,
                    legacy_reload=getattr(self.settings, 'ssh_legacy_reload', False)
                )
                
                if not success:
                    raise Exception(f"SSH restoration failed: {error_msg}")
                    
            elif self.settings.enforcement_method == 'api':
                # Use API method
                if not self.settings.api_warning_acknowledged:
                    raise Exception(
                        "API method selected but warning not acknowledged. "
                        "Please acknowledge the API warning in settings before using this method."
                    )
                
                console_output.append("Using API method...")
                success = self.pfsense_client.restore_config_api(baseline_config)
                if success:
                    console_output.append("✓ Configuration restored via API")
                else:
                    console_output.append("✗ API restoration failed")
                
            else:
                # Fallback to web interface method
                console_output.append("Using Web Interface method (fallback)...")
                success = self.pfsense_client.restore_config(baseline_config)
            
            if not success:
                raise Exception("Configuration restoration returned False")
            
            # Verify restoration by scanning again
            console_output.append("")
            console_output.append("Verifying restoration...")
            time.sleep(5)  # Wait for firewall to apply changes
            verification_scan = self.perform_scan()
            
            verification = {
                'scan_success': verification_scan.success,
                'has_changes': verification_scan.diff.has_changes if verification_scan.diff else None,
                'method': self.settings.enforcement_method
            }
            
            if verification_scan.success:
                if verification_scan.diff and not verification_scan.diff.has_changes:
                    console_output.append("✓ Verification passed - configuration matches baseline")
                else:
                    console_output.append("⚠ Verification: some changes may still be present")
            else:
                console_output.append("⚠ Verification scan failed")
            
            # Update last enforcement time
            self._last_enforcement_time = datetime.utcnow()
            
            # Trigger remediation sound if enforcement successful and sound enabled
            if self.settings.sound_enabled:
                self._trigger_sound('remediation')
                logger.info("Remediation sound triggered")
            
            result = EnforcementResult(
                success=True,
                timestamp=datetime.utcnow(),
                components=['all'],
                error=None,
                verification=verification,
                console_output=console_output
            )
            
            # Log enforcement
            self.change_logger.log_enforcement({
                'success': True,
                'components': ['all'],
                'verification': verification,
                'method': self.settings.enforcement_method
            })
            
            logger.info(f"Baseline enforcement completed successfully via {self.settings.enforcement_method}")
            return result
            
        except Exception as e:
            logger.error(f"Enforcement failed: {e}")
            
            # Add error to console output
            if 'console_output' not in locals():
                console_output = []
            console_output.append("")
            console_output.append(f"✗ ERROR: {str(e)}")
            
            result = EnforcementResult(
                success=False,
                timestamp=datetime.utcnow(),
                components=[],
                error=str(e),
                verification={},
                console_output=console_output
            )
            
            # Log enforcement failure
            self.change_logger.log_enforcement({
                'success': False,
                'components': [],
                'error': str(e),
                'method': getattr(self.settings, 'enforcement_method', 'unknown')
            })
            
            return result
    
    def _monitoring_loop(self) -> None:
        """
        Main monitoring loop (runs in background thread).
        
        CRITICAL DESIGN:
        - Checks stop signal FIRST
        - Reloads settings each iteration
        - EXITS IMMEDIATELY if monitoring is disabled
        - Only ONE scan runs at a time
        - Never scans when disabled
        """
        logger.info("=" * 80)
        logger.info("MONITORING LOOP STARTED - Thread is now alive")
        logger.info("=" * 80)
        
        last_session_check = 0
        last_config_scan = 0
        
        while True:
            # CRITICAL: Check stop signal FIRST, before anything else
            if self._stop_event.is_set():
                logger.info("Stop signal received at loop start, exiting monitoring loop")
                break
            
            # CRITICAL: Check _running flag
            if not self._running:
                logger.info("_running flag is False, exiting monitoring loop")
                break
            
            try:
                current_time = time.time()
                
                # CRITICAL: Reload settings from disk each iteration
                try:
                    from .settings_manager import SettingsManager
                    settings_file = Path(self.config_manager.storage_path).parent / 'config.json'
                    if settings_file.exists():
                        settings_manager = SettingsManager(str(settings_file))
                        self.settings = settings_manager.load_settings()
                        logger.debug(f"Reloaded settings from {settings_file}")
                    else:
                        logger.debug(f"Settings file not found at {settings_file}, using cached settings")
                except Exception as e:
                    logger.warning(f"Failed to reload settings from disk: {e}")
                
                session_frequency = getattr(self.settings, 'session_monitor_frequency', 60)
                session_monitoring_enabled = getattr(self.settings, 'session_monitor_enabled', False)
                config_monitoring_enabled = getattr(self.settings, 'config_monitoring_enabled', False)
                scan_frequency = self.settings.scan_frequency_seconds
                enforcement_enabled = self.settings.enforcement_enabled
                
                # Keep SSH connection alive if setting is enabled
                ssh_keep_alive = getattr(self.settings, 'ssh_keep_alive', False)
                if ssh_keep_alive:
                    try:
                        self._get_ssh_client()  # Establishes/maintains persistent connection
                    except Exception as e:
                        logger.debug(f"SSH keep-alive: {e}")
                
                logger.debug(f"Settings check: config_monitoring={config_monitoring_enabled}, session_monitoring={session_monitoring_enabled}")
                
                # Check for active sessions if session monitoring is enabled
                # NOTE: Session monitoring is INDEPENDENT of config monitoring
                if (session_monitoring_enabled and 
                    (current_time - last_session_check) >= session_frequency):
                    try:
                        logger.debug("Checking active sessions...")
                        self._check_active_sessions()
                        last_session_check = current_time
                        logger.debug(f"Session check completed at {current_time}")
                    except Exception as e:
                        logger.error(f"Error checking active sessions: {e}", exc_info=True)
                
                # CRITICAL: If config monitoring is disabled, EXIT IMMEDIATELY
                # But only if session monitoring is also disabled
                if not config_monitoring_enabled and not session_monitoring_enabled and not ssh_keep_alive:
                    logger.info("=" * 80)
                    logger.info("CONFIG AND SESSION MONITORING ARE BOTH DISABLED - EXITING MONITORING LOOP IMMEDIATELY")
                    logger.info("=" * 80)
                    self._running = False
                    break
                
                # If only session monitoring is enabled, skip config scan
                if not config_monitoring_enabled:
                    # Only session monitoring (or SSH keep-alive) is active - sleep and continue
                    sleep_time = session_frequency if session_monitoring_enabled else 30
                    logger.debug(f"Config monitoring disabled. Sleeping for {sleep_time}s")
                    if self._stop_event.wait(timeout=sleep_time):
                        logger.info("Stop signal received during sleep, exiting monitoring loop")
                        break
                    continue
                
                # Config monitoring is enabled - perform scan if frequency reached
                if (current_time - last_config_scan) >= scan_frequency:
                    try:
                        # CRITICAL: Prevent concurrent scans with proper locking
                        with self._scan_lock:
                            # CRITICAL: Check time again INSIDE the lock
                            if (current_time - last_config_scan) < scan_frequency:
                                logger.debug(f"Scan frequency not reached yet")
                            elif self._scan_in_progress:
                                logger.warning("Scan already in progress, skipping this iteration")
                            else:
                                self._scan_in_progress = True
                                try:
                                    logger.info(f">>> STARTING CONFIG SCAN <<<")
                                    
                                    # Capture real start time for accurate task duration
                                    from datetime import timezone as _tz
                                    scan_started = datetime.now(_tz.utc)
                                    
                                    # Create IN_PROGRESS task so it shows in the task view immediately
                                    scan_task_id = self._start_auto_task("scan")
                                    
                                    # Perform scan
                                    scan_result = self.perform_scan()
                                    
                                    # UPDATE TIME AFTER SCAN to prevent duplicate scans
                                    last_config_scan = current_time
                                    
                                    logger.info(f">>> SCAN COMPLETED: success={scan_result.success}, has_changes={scan_result.diff.has_changes if scan_result.diff else None} <<<")
                                    
                                    # Complete the IN_PROGRESS task (or create new if no task_id)
                                    self._log_auto_task("scan", scan_result.success, result=scan_result, error=scan_result.error if not scan_result.success else None, started_at=scan_started, task_id=scan_task_id)
                                    
                                    # --- Baseline state-transition detection ---
                                    if scan_result.success and scan_result.diff is not None and self._firewall_id:
                                        _current_matches = not scan_result.diff.has_changes
                                        _prev = self._previous_baseline_match.get(self._firewall_id)
                                        # Emit events only on state transitions
                                        if _prev is not None and _prev != _current_matches:
                                            # Resolve firewall display name
                                            _fw_name = self._firewall_id
                                            try:
                                                if self._app is not None:
                                                    _registry = self._app.config.get('firewall_registry')
                                                    if _registry:
                                                        _profile = _registry.get_firewall(self._firewall_id)
                                                        if _profile:
                                                            _fw_name = _profile.name
                                            except Exception:
                                                pass
                                            if _current_matches:
                                                # Was drifted, now matches → restore
                                                self._emit_baseline_event(self._firewall_id, _fw_name, 'baseline_restore')
                                            else:
                                                # Was matching, now drifted → drift
                                                self._emit_baseline_event(self._firewall_id, _fw_name, 'baseline_drift')
                                        self._previous_baseline_match[self._firewall_id] = _current_matches
                                    
                                    # Check if enforcement is needed
                                    if scan_result.success and scan_result.diff and scan_result.diff.has_changes:
                                        logger.warning("!!! CONFIGURATION DRIFT DETECTED !!!")
                                        
                                        if enforcement_enabled:
                                            if self._should_enforce():
                                                logger.info("Changes detected and enforcement enabled - enforcing baseline")
                                                enforce_started = datetime.now(_tz.utc)
                                                # Create IN_PROGRESS task for enforcement
                                                enforce_task_id = self._start_auto_task("enforcement")
                                                enforce_result = self.enforce_baseline()
                                                # Complete the IN_PROGRESS enforcement task
                                                enforce_success = getattr(enforce_result, 'success', True) if enforce_result else True
                                                enforce_error = getattr(enforce_result, 'error', None) if enforce_result else None
                                                self._log_auto_task("enforcement", enforce_success, result=enforce_result, error=enforce_error, started_at=enforce_started, task_id=enforce_task_id)
                                            else:
                                                logger.info(f"Changes detected but enforcement frequency not reached")
                                        else:
                                            logger.info("Configuration drift detected but enforcement disabled - no action taken")
                                    elif scan_result.success:
                                        logger.info("Configuration matches baseline - no changes detected")
                                    else:
                                        logger.error(f"Scan failed: {scan_result.error}")
                                finally:
                                    self._scan_in_progress = False
                    except Exception as e:
                        logger.error(f"Error in config scan: {e}", exc_info=True)
                        self._failure_count += 1
                        self._scan_in_progress = False
                
                # Determine sleep time based on what's enabled
                sleep_time = 10  # Default short sleep
                if session_monitoring_enabled:
                    sleep_time = min(sleep_time, session_frequency)
                if config_monitoring_enabled:
                    sleep_time = min(sleep_time, scan_frequency)
                
                logger.debug(f"Monitoring loop sleeping for {sleep_time}s")
                
                # CRITICAL: Wait for next iteration (or stop signal)
                if self._stop_event.wait(timeout=sleep_time):
                    logger.info("Stop signal received during sleep, exiting monitoring loop")
                    break
                
            except Exception as e:
                logger.error(f"Error in monitoring loop: {e}", exc_info=True)
                self.change_logger.log_error(e, "Monitoring loop")
                self._failure_count += 1
        
        logger.info("=" * 80)
        logger.info("MONITORING LOOP ENDED - Thread is now dead")
        logger.info("=" * 80)
    
    def _check_active_sessions(self) -> None:
        """
        Check for active SSH and Web GUI sessions and store them in sessions_history.json.
        
        This method is called periodically to detect and log active sessions.
        Stores current sessions in sessions_history.json with a 'current_sessions' key
        so the API endpoint can read cached data instead of making new SSH connections.
        
        ISSUE 2 FIX: Properly creates and closes SSH connections to avoid connection leaks.
        """
        try:
            from pathlib import Path
            import json
            import os
            # Use per-firewall directory if available
            fw_dir = Path(self.config_manager.storage_path).parent
            if fw_dir.exists():
                history_file = fw_dir / 'sessions_history.json'
            else:
                data_dir = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
                history_file = Path(data_dir) / 'sessions_history.json'
            
            # Load current history
            history = {'ssh': [], 'web': [], 'known_ips': [], 'blocked_ips': [], 'current_sessions': {}}
            if history_file.exists():
                try:
                    with open(history_file, 'r') as f:
                        history = json.load(f)
                except:
                    pass
            
            # Get tool IP from settings
            tool_ip = getattr(self.settings, 'session_monitor_exclude_ip', '') or ''
            
            # Get trusted IPs list - split by newlines (handle both \n and \r\n)
            trusted_ips_str = getattr(self.settings, 'trusted_ips', '') or ''
            # Replace \r\n with \n first, then split
            trusted_ips_str = trusted_ips_str.replace('\r\n', '\n').replace('\r', '\n')
            trusted_ips = [ip.strip() for ip in trusted_ips_str.split('\n') if ip.strip()]
            
            # ISSUE 2 FIX: Use persistent SSH client (reuses connection, auto-reconnects)
            ssh_client = self._get_ssh_client()
            
            # Get SSH sessions
            ssh_sessions = self._get_ssh_sessions(ssh_client, tool_ip)
            web_sessions = self._get_web_sessions(ssh_client, tool_ip)
            
            # Don't disconnect — persistent connection stays alive for reuse
            
            # Check for new sessions and trigger sounds/notifications
            new_ssh_sessions = []
            new_web_sessions = []
            
            # Add new sessions to history and detect new ones
            for session in ssh_sessions:
                if session not in history['ssh']:
                    history['ssh'].append(session)
                    new_ssh_sessions.append(session)
                    logger.info(f"New SSH session detected: {session.get('user')} from {session.get('from_ip')}")
            
            for session in web_sessions:
                if session not in history['web']:
                    history['web'].append(session)
                    new_web_sessions.append(session)
                    logger.info(f"New Web session detected: {session.get('user')} from {session.get('ip')}")
            
            # Trigger sounds and notifications for new sessions
            logger.debug(f"Session monitoring - sound enabled: {self.settings.session_monitor_sound}, notifications enabled: {self.settings.session_monitor_notifications}")
            logger.debug(f"New SSH sessions: {len(new_ssh_sessions)}, New Web sessions: {len(new_web_sessions)}")
            
            if self.settings.session_monitor_sound or self.settings.session_monitor_notifications:
                for session in new_ssh_sessions:
                    from_ip = session.get('from_ip', '')
                    logger.debug(f"Processing SSH session: user={session.get('user')}, from_ip={from_ip}, tool_ip={tool_ip}, trusted_ips={trusted_ips}")
                    # Don't alert for tool IP or trusted IPs
                    if from_ip and from_ip != tool_ip and from_ip not in trusted_ips:
                        logger.info(f"Triggering sound/notification for SSH session from {from_ip}")
                        if self.settings.session_monitor_sound:
                            self._trigger_sound('ssh_session')
                        if self.settings.session_monitor_notifications:
                            self._trigger_notification('ssh', session)
                    else:
                        logger.debug(f"Skipping SSH session alert: from_ip={from_ip}, tool_ip={tool_ip}, in_trusted={from_ip in trusted_ips}")
                
                for session in new_web_sessions:
                    from_ip = session.get('ip', '')
                    logger.debug(f"Processing Web session: user={session.get('user')}, ip={from_ip}, tool_ip={tool_ip}, trusted_ips={trusted_ips}")
                    # Don't alert for tool IP or trusted IPs
                    if from_ip and from_ip != tool_ip and from_ip not in trusted_ips:
                        logger.info(f"Triggering sound/notification for Web session from {from_ip}")
                        if self.settings.session_monitor_sound:
                            self._trigger_sound('web_session')
                        if self.settings.session_monitor_notifications:
                            self._trigger_notification('web', session)
                    else:
                        logger.debug(f"Skipping Web session alert: from_ip={from_ip}, tool_ip={tool_ip}, in_trusted={from_ip in trusted_ips}")
            
            # Keep only last 100 sessions
            history['ssh'] = history['ssh'][-100:]
            history['web'] = history['web'][-100:]
            
            # ISSUE 2 FIX: Store current sessions in sessions_history.json
            # This allows the API endpoint to read cached data instead of making new SSH connections
            history['current_sessions'] = {
                'ssh': ssh_sessions,
                'web': web_sessions,
                'timestamp': datetime.utcnow().isoformat()
            }
            
            # Save history
            history_file.parent.mkdir(parents=True, exist_ok=True)
            with open(history_file, 'w') as f:
                json.dump(history, f, indent=2, default=str)
            
            # TASK: Record all sessions to a comprehensive audit log
            self._record_sessions_to_audit_log(ssh_sessions, web_sessions)
            
            logger.info(f"Stored {len(ssh_sessions)} SSH and {len(web_sessions)} Web sessions in history")
            
        except Exception as e:
            logger.error(f"Error in _check_active_sessions: {e}")
    
    def _get_ssh_sessions(self, ssh_client, tool_ip: str = '') -> list:
        """Get active SSH sessions.
        
        Args:
            ssh_client: PFSenseSSHClient instance to use for commands
            tool_ip: IP address of the monitoring tool (to exclude from alerts)
            
        Returns:
            List of SSH session dictionaries
        """
        try:
            stdout, _, _ = ssh_client.execute_command('who')
            sessions = []
            
            # First, try to get SSH connection IPs from ss/netstat
            ssh_ips = {}
            try:
                # Try ss command first (newer systems)
                ss_output, _, _ = ssh_client.execute_command('ss -tnp 2>/dev/null | grep sshd || echo ""')
                logger.debug(f"ss output: {ss_output[:200] if ss_output else 'empty'}")
                if ss_output:
                    for line in ss_output.strip().split('\n'):
                        if 'sshd' in line and ':22' in line:
                            parts = line.split()
                            if len(parts) >= 5:
                                # Extract remote IP from "ESTAB" line
                                remote = parts[4] if len(parts) > 4 else ''
                                if ':' in remote:
                                    ip = remote.rsplit(':', 1)[0]
                                    if ip and ip != '127.0.0.1':
                                        ssh_ips[ip] = True
                                        logger.debug(f"Found SSH IP from ss: {ip}")
            except Exception as e:
                logger.debug(f"ss command failed: {e}")
                pass
            
            # Fallback to netstat if ss didn't work
            if not ssh_ips:
                try:
                    netstat_output, _, _ = ssh_client.execute_command('netstat -tnp 2>/dev/null | grep sshd || echo ""')
                    logger.debug(f"netstat output: {netstat_output[:200] if netstat_output else 'empty'}")
                    if netstat_output:
                        for line in netstat_output.strip().split('\n'):
                            if 'sshd' in line and ':22' in line:
                                parts = line.split()
                                if len(parts) >= 5:
                                    remote = parts[4] if len(parts) > 4 else ''
                                    if ':' in remote:
                                        ip = remote.rsplit(':', 1)[0]
                                        if ip and ip != '127.0.0.1':
                                            ssh_ips[ip] = True
                                            logger.debug(f"Found SSH IP from netstat: {ip}")
                except Exception as e:
                    logger.debug(f"netstat command failed: {e}")
                    pass
            
            logger.debug(f"SSH IPs found: {list(ssh_ips.keys())}")
            logger.debug(f"who output: {stdout[:200] if stdout else 'empty'}")
            
            for line in stdout.strip().split('\n'):
                if not line.strip():
                    continue
                
                # Parse 'who' output: user tty date time (ip)
                # Extract IP from parentheses at end of line
                from_ip = ''
                if '(' in line and ')' in line:
                    from_ip = line[line.rfind('(')+1:line.rfind(')')]
                
                # If no IP found in parentheses, try to match with SSH connection IPs
                if not from_ip and ssh_ips:
                    # Use the first available SSH IP as fallback
                    from_ip = list(ssh_ips.keys())[0] if ssh_ips else ''
                
                # Skip tool IP
                if from_ip == tool_ip:
                    logger.debug(f"Skipping SSH session from tool IP: {from_ip}")
                    continue
                
                parts = line.split()
                if len(parts) >= 2:
                    user = parts[0]
                    tty = parts[1]
                    
                    # Determine source
                    source = 'SSH'
                    if tty.startswith('ttyv'):
                        source = 'Console'
                    elif tty.startswith('ttyu'):
                        source = 'Serial'
                    
                    session_dict = {
                        'user': user,
                        'tty': tty,
                        'from_ip': from_ip,
                        'source': source,
                        'detected_at': datetime.utcnow().isoformat(),
                        'is_tool': from_ip == tool_ip
                    }
                    sessions.append(session_dict)
                    logger.debug(f"SSH session: {session_dict}")
            
            logger.info(f"Found {len(sessions)} SSH sessions")
            return sessions
        except Exception as e:
            logger.error(f"Error getting SSH sessions: {e}", exc_info=True)
            return []
    
    def _get_web_sessions(self, ssh_client, tool_ip: str = '') -> list:
        """Get active Web GUI sessions.
        
        Uses multiple methods to detect Web GUI sessions:
        1. Check nginx/httpd access logs for RECENT activity (last 5 minutes)
        2. Check active connections on web ports (fallback)
        
        Args:
            ssh_client: PFSenseSSHClient instance to use for commands
            tool_ip: IP address of the monitoring tool (to exclude from alerts)
            
        Returns:
            List of Web session dictionaries
        """
        try:
            sessions = []
            
            # Method 1: Check web server access logs for RECENT activity
            # This is more reliable than just checking network connections
            try:
                # Check common PFSense web server log locations
                # PFSense typically uses nginx
                log_paths = [
                    '/var/log/nginx.log',
                    '/var/log/httpd-access.log',
                    '/var/log/lighttpd-access.log',
                    '/var/log/nginx-access.log',
                    '/var/log/httpd.log'
                ]
                
                for log_path in log_paths:
                    # Get last 500 lines of the log file to have more data to work with
                    stdout, _, _ = ssh_client.execute_command(f'tail -500 {log_path} 2>/dev/null || echo ""')
                    
                    if stdout and 'No such file' not in stdout:
                        logger.debug(f"Web log check on {log_path}: found {len(stdout.split(chr(10)))} lines")
                        
                        # Parse log entries - look for RECENT entries (last 5 minutes)
                        import re
                        from datetime import datetime, timedelta
                        
                        now = datetime.utcnow()
                        five_min_ago = now - timedelta(minutes=5)
                        
                        # STRICTER: Only consider activity from the last 2 minutes for web sessions
                        # Web sessions are typically short-lived, so 2 minutes is more accurate
                        two_min_ago = now - timedelta(minutes=2)
                        
                        # Track IPs and their activity
                        ip_activity = {}
                        
                        for line in stdout.strip().split('\n'):
                            if not line.strip():
                                continue
                            
                            # Try to extract IP from log line
                            # PFSense nginx format: Jan 29 17:40:27 hostname nginx: IP - - [timestamp] "METHOD /path HTTP/1.1" status size
                            # Apache format: IP - - [timestamp] "METHOD /path HTTP/1.1" status size
                            match = re.search(r'nginx: (\d+\.\d+\.\d+\.\d+)', line)
                            if not match:
                                # Try Apache format
                                match = re.search(r'(\d+\.\d+\.\d+\.\d+) - -', line)
                            
                            if match:
                                ip = match.group(1)
                                
                                # Skip localhost and tool IP
                                if ip and ip != '127.0.0.1' and ip != tool_ip:
                                    # Try to extract timestamp from log line to check if it's recent
                                    # Look for timestamp patterns like [29/Jan/2026:17:40:27 or Jan 29 17:40:27
                                    time_match = re.search(r'\[(\d{2})/(\w+)/(\d{4}):(\d{2}):(\d{2}):(\d{2})', line)
                                    is_recent = True
                                    
                                    if time_match:
                                        try:
                                            day, month_str, year, hour, minute, second = time_match.groups()
                                            # Parse the timestamp
                                            from calendar import monthrange
                                            months = {'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
                                                     'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12}
                                            month = months.get(month_str, 1)
                                            log_time = datetime(int(year), month, int(day), int(hour), int(minute), int(second))
                                            
                                            # Check if this log entry is within the last 2 minutes (stricter)
                                            is_recent = log_time >= two_min_ago
                                            logger.debug(f"Log entry time: {log_time}, is_recent: {is_recent}, now: {now}, two_min_ago: {two_min_ago}")
                                        except Exception as e:
                                            logger.debug(f"Error parsing timestamp: {e}, assuming recent")
                                            is_recent = True
                                    else:
                                        # If we can't parse timestamp, assume it's recent (last 100 lines should be recent)
                                        logger.debug(f"Could not parse timestamp from line, assuming recent")
                                        is_recent = True
                                    
                                    # Only track if recent
                                    if is_recent:
                                        # Track this IP's activity
                                        if ip not in ip_activity:
                                            ip_activity[ip] = {
                                                'last_seen': datetime.utcnow().isoformat(),
                                                'requests': 1
                                            }
                                        else:
                                            ip_activity[ip]['requests'] += 1
                                            ip_activity[ip]['last_seen'] = datetime.utcnow().isoformat()
                        
                        # Convert to session list
                        for ip, activity in ip_activity.items():
                            # Skip tool IP
                            if ip == tool_ip:
                                logger.debug(f"Skipping Web session from tool IP: {ip}")
                                continue
                            
                            if not any(s['ip'] == ip for s in sessions):
                                session_dict = {
                                    'user': 'web session',
                                    'ip': ip,
                                    'port': '443',
                                    'detected_at': activity['last_seen'],
                                    'is_tool': ip == tool_ip,
                                    'source': 'web_log'
                                }
                                sessions.append(session_dict)
                                logger.debug(f"Web session from log: {session_dict}")
                        
                        # If we found sessions in this log, don't check others
                        if sessions:
                            logger.info(f"Found {len(sessions)} Web sessions from {log_path}")
                            break
            except Exception as e:
                logger.debug(f"Error checking web logs: {e}")
            
            # Method 2: Check active network connections on web ports (fallback)
            # This is a fallback if logs don't work
            if not sessions:
                try:
                    ports_to_check = ['443', '8443', '80', '8080']
                    
                    for port in ports_to_check:
                        try:
                            # Use ss command first (more reliable than netstat)
                            stdout, _, _ = ssh_client.execute_command(f'ss -tnp 2>/dev/null | grep ":{port}" | grep ESTAB || echo ""')
                            
                            if not stdout:
                                # Fallback to netstat
                                stdout, _, _ = ssh_client.execute_command(f'netstat -tnp 2>/dev/null | grep ":{port}" | grep ESTABLISHED || echo ""')
                            
                            logger.debug(f"Web sessions check on port {port}: {stdout[:200] if stdout else 'empty'}")
                            
                            if stdout:
                                for line in stdout.strip().split('\n'):
                                    if not line.strip():
                                        continue
                                    
                                    parts = line.split()
                                    if len(parts) >= 5:
                                        try:
                                            # Extract remote IP from the connection
                                            # Format: proto recv-q send-q local-addr remote-addr state [pid/program]
                                            remote = parts[4]
                                            if ':' in remote:
                                                ip = remote.rsplit(':', 1)[0]
                                                
                                                # Skip localhost and tool IP
                                                if ip and ip != '127.0.0.1' and ip != '::1' and ip != tool_ip:
                                                    # Check if this IP is already in our sessions
                                                    if not any(s['ip'] == ip for s in sessions):
                                                        session_dict = {
                                                            'user': 'web session',
                                                            'ip': ip,
                                                            'port': port,
                                                            'detected_at': datetime.utcnow().isoformat(),
                                                            'is_tool': ip == tool_ip,
                                                            'source': 'network'
                                                        }
                                                        sessions.append(session_dict)
                                                        logger.debug(f"Web session on port {port}: {session_dict}")
                                        except Exception as e:
                                            logger.debug(f"Error parsing web session line: {line}, error: {e}")
                                            continue
                        except Exception as e:
                            logger.debug(f"Error checking port {port}: {e}")
                            continue
                except Exception as e:
                    logger.debug(f"Error in network-based web session detection: {e}")
            
            logger.info(f"Found {len(sessions)} Web GUI sessions")
            return sessions
            
        except Exception as e:
            logger.error(f"Error in _get_web_sessions: {e}", exc_info=True)
            return []
    
    def _trigger_sound(self, sound_type: str) -> None:
        """
        Trigger a sound alert by queuing it to the sound_triggers.json file.
        
        The web interface will poll /api/sounds/triggers and play the sounds.
        This avoids blocking the monitoring thread on audio playback.
        
        Args:
            sound_type: Type of sound ('ssh_session', 'web_session', 'drift', 'remediation')
        """
        try:
            import json
            import os
            from pathlib import Path
            
            # Use per-firewall directory if available, otherwise fall back to global
            fw_dir = Path(self.config_manager.storage_path).parent
            sound_trigger_file = fw_dir / 'sound_triggers.json'
            if not fw_dir.exists():
                data_dir = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
                sound_trigger_file = Path(data_dir) / 'sound_triggers.json'
            
            logger.info(f"Triggering sound: {sound_type}")
            
            # Ensure directory exists
            sound_trigger_file.parent.mkdir(parents=True, exist_ok=True)
            
            # Load existing triggers
            triggers = []
            if sound_trigger_file.exists():
                try:
                    with open(sound_trigger_file, 'r') as f:
                        triggers = json.load(f)
                except Exception as e:
                    logger.warning(f"Failed to load existing triggers: {e}")
                    triggers = []
            
            # Add new trigger
            new_trigger = {
                'type': sound_type,
                'timestamp': datetime.utcnow().isoformat()
            }
            triggers.append(new_trigger)
            
            # Keep only last 20 triggers
            triggers = triggers[-20:]
            
            # Save triggers
            with open(sound_trigger_file, 'w') as f:
                json.dump(triggers, f, indent=2)
            
            logger.info(f"Sound queued: {sound_type}")
        except Exception as e:
            logger.error(f"Error triggering sound: {e}", exc_info=True)
    
    def _trigger_notification(self, session_type: str, session: Dict[str, Any]) -> None:
        """
        Trigger a notification for a new session.
        
        Stores notification in a file that the web interface will read and display.
        
        Args:
            session_type: Type of session ('ssh' or 'web')
            session: Session details dictionary
        """
        try:
            import json
            import os
            from pathlib import Path
            
            # Use per-firewall directory if available
            fw_dir = Path(self.config_manager.storage_path).parent
            notifications_file = fw_dir / 'notifications.json'
            if not fw_dir.exists():
                data_dir = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
                notifications_file = Path(data_dir) / 'notifications.json'
            
            # Load existing notifications
            notifications = []
            if notifications_file.exists():
                try:
                    with open(notifications_file, 'r') as f:
                        notifications = json.load(f)
                except:
                    notifications = []
            
            # Add new notification
            notification = {
                'type': 'new_session',
                'session_type': session_type,
                'session': session,
                'timestamp': datetime.utcnow().isoformat(),
                'read': False
            }
            notifications.append(notification)
            
            # Keep only last 20 notifications
            notifications = notifications[-20:]
            
            # Save notifications
            with open(notifications_file, 'w') as f:
                json.dump(notifications, f, indent=2, default=str)
            
            logger.info(f"Notification queued: new {session_type} session from {session.get('from_ip') or session.get('ip')}")
        except Exception as e:
            logger.error(f"Error triggering notification: {e}")
    
    def _record_sessions_to_audit_log(self, ssh_sessions: list, web_sessions: list) -> None:
        """
        Record all active sessions to a comprehensive audit log file.
        
        This creates a persistent record of all sessions detected, with timestamps.
        Used for the Session Audit page to show historical session activity.
        
        Args:
            ssh_sessions: List of active SSH sessions
            web_sessions: List of active Web sessions
        """
        try:
            import json
            import os
            from pathlib import Path
            
            # Use per-firewall directory if available
            fw_dir = Path(self.config_manager.storage_path).parent
            if fw_dir.exists():
                audit_log_file = fw_dir / 'sessions_audit.json'
            else:
                data_dir = os.getenv('DCM_DATA_DIR', str(Path.home() / '.dcm-apt-manager'))
                audit_log_file = Path(data_dir) / 'sessions_audit.json'
            
            # Load existing audit log
            audit_log = []
            if audit_log_file.exists():
                try:
                    with open(audit_log_file, 'r') as f:
                        audit_log = json.load(f)
                except:
                    audit_log = []
            
            # Record current timestamp
            current_time = datetime.utcnow().isoformat()
            
            # Add SSH sessions to audit log
            for session in ssh_sessions:
                audit_entry = {
                    'timestamp': current_time,
                    'type': 'ssh',
                    'user': session.get('user', 'unknown'),
                    'ip': session.get('from_ip', 'unknown'),
                    'tty': session.get('tty', 'unknown'),
                    'source': session.get('source', 'SSH'),
                    'detected_at': session.get('detected_at', current_time)
                }
                audit_log.append(audit_entry)
            
            # Add Web sessions to audit log
            for session in web_sessions:
                audit_entry = {
                    'timestamp': current_time,
                    'type': 'web',
                    'user': session.get('user', 'web session'),
                    'ip': session.get('ip', 'unknown'),
                    'port': session.get('port', '443'),
                    'source': session.get('source', 'web_log'),
                    'detected_at': session.get('detected_at', current_time)
                }
                audit_log.append(audit_entry)
            
            # Keep only last 10000 entries (about 1 week of data at 1-minute intervals)
            audit_log = audit_log[-10000:]
            
            # Save audit log
            audit_log_file.parent.mkdir(parents=True, exist_ok=True)
            with open(audit_log_file, 'w') as f:
                json.dump(audit_log, f, indent=2, default=str)
            
            logger.debug(f"Recorded {len(ssh_sessions)} SSH and {len(web_sessions)} Web sessions to audit log")
        except Exception as e:
            logger.error(f"Error recording sessions to audit log: {e}", exc_info=True)
    
    def _calculate_sleep_time(self) -> float:
        """
        Calculate sleep time until next scan with exponential backoff.
        
        Returns:
            Sleep time in seconds
        """
        base_frequency = self.settings.scan_frequency_seconds
        
        if self._failure_count == 0:
            return base_frequency
        
        # Exponential backoff: 2^failures * base_frequency
        backoff = min(
            base_frequency * (2 ** self._failure_count),
            self._max_backoff
        )
        
        logger.info(f"Using backoff: {backoff}s (failures: {self._failure_count})")
        return backoff
    
    def _should_enforce(self) -> bool:
        """
        Determine if enforcement should occur based on frequency.
        
        Returns:
            True if enforcement should occur
        """
        if self._last_enforcement_time is None:
            return True
        
        elapsed = (datetime.utcnow() - self._last_enforcement_time).total_seconds()
        return elapsed >= self.settings.enforcement_frequency_seconds
    
    def get_status(self) -> Dict[str, Any]:
        """
        Get current monitoring status.
        
        Returns:
            Dictionary with status information
        """
        return {
            'running': self._running,
            'last_scan_time': self._last_scan_time.isoformat() if self._last_scan_time else None,
            'last_enforcement_time': self._last_enforcement_time.isoformat() if self._last_enforcement_time else None,
            'enforcement_enabled': self.settings.enforcement_enabled,
            'scan_frequency_seconds': self.settings.scan_frequency_seconds,
            'enforcement_frequency_seconds': self.settings.enforcement_frequency_seconds,
            'failure_count': self._failure_count
        }
