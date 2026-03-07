"""
Thread-safe Engine Cache for DCM Pfsense APT Manager.

Provides a thread-safe cache of MonitoringEngine instances keyed by firewall ID.
Uses double-check locking to minimize lock contention while ensuring safe
concurrent access from multiple worker threads.
"""

import time
import threading
import logging
from typing import Dict, Optional

from dcm_pfsense_apt_manager.core.firewall_registry import FirewallRegistry
from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine
from dcm_pfsense_apt_manager.core.pfsense_client import PFSenseClient, PFSenseConnectionError
from dcm_pfsense_apt_manager.core.config_manager import ConfigurationManager
from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger
from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager

logger = logging.getLogger(__name__)


class EngineCache:
    """
    Thread-safe cache of MonitoringEngine instances.

    Replaces the module-level ``_fw_engines`` dict / ``_fw_engines_lock``
    pattern with a dedicated class that encapsulates double-check locking,
    failure cooldown tracking, and graceful shutdown.
    """

    def __init__(self, registry: FirewallRegistry, cooldown: int = 30):
        """
        Args:
            registry: FirewallRegistry used to resolve per-firewall paths and settings.
            cooldown: Seconds to wait before retrying after an engine creation failure.
        """
        self._registry = registry
        self._cooldown = cooldown
        self._lock = threading.Lock()
        self._engines: Dict[str, MonitoringEngine] = {}
        self._failures: Dict[str, float] = {}
        self._task_queue = None
        self._app = None

    def set_task_queue(self, task_queue) -> None:
        """Attach a TaskQueue so engines log automatic operations."""
        self._task_queue = task_queue

    def set_app(self, app) -> None:
        """Attach the Flask app so engines can emit SocketIO events."""
        self._app = app

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_engine(self, fw_id: str) -> MonitoringEngine:
        """Return the cached engine for *fw_id*, creating it if necessary.

        Uses double-check locking: a fast unlocked read first, then a locked
        re-check + creation path to avoid holding the lock on every call.

        Raises:
            PFSenseConnectionError: if the engine was recently created and
                failed, and the cooldown has not yet elapsed.
            Exception: any error from engine construction is propagated after
                recording the failure timestamp.
        """
        # Fast path — no lock
        engine = self._engines.get(fw_id)
        if engine is not None:
            return engine

        # Check cooldown before acquiring the lock
        now = time.time()
        fail_ts = self._failures.get(fw_id)
        if fail_ts is not None and now - fail_ts < self._cooldown:
            raise PFSenseConnectionError(
                "pfSense connection recently failed. Will retry automatically."
            )

        # Slow path — acquire lock and double-check
        with self._lock:
            engine = self._engines.get(fw_id)
            if engine is not None:
                return engine

            try:
                engine = self._create_engine(fw_id)
                self._attach_task_queue(engine, fw_id)
                self._engines[fw_id] = engine
                self._failures.pop(fw_id, None)
                logger.info("Created monitoring engine for firewall %s", fw_id)
                return engine
            except Exception:
                self._failures[fw_id] = time.time()
                logger.error("Failed to create engine for firewall %s", fw_id, exc_info=True)
                raise

    def reset_engine(self, fw_id: str) -> None:
        """Stop and remove the engine for *fw_id*."""
        with self._lock:
            engine = self._engines.pop(fw_id, None)
            self._failures.pop(fw_id, None)
        if engine is not None:
            try:
                engine.stop_monitoring()
            except Exception:
                logger.warning("Error stopping engine for firewall %s", fw_id, exc_info=True)

    def shutdown_all(self) -> None:
        """Stop every cached engine — used during graceful application shutdown."""
        with self._lock:
            engines = list(self._engines.items())
            self._engines.clear()
            self._failures.clear()
        for fw_id, engine in engines:
            try:
                engine.stop_monitoring()
            except Exception:
                logger.warning("Error stopping engine for firewall %s during shutdown", fw_id, exc_info=True)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _create_engine(self, fw_id: str) -> MonitoringEngine:
        """Build a new MonitoringEngine for the given firewall.

        Reads per-firewall settings, constructs the PFSenseClient,
        ConfigurationManager, and ChangeLogger, then returns a fresh engine.
        """
        settings_mgr = SettingsManager(str(self._registry.get_config_file(fw_id)))
        settings = settings_mgr.load_settings()

        pfsense_client = PFSenseClient(
            settings.pfsense_host,
            settings.pfsense_username,
            settings.pfsense_password,
        )
        config_manager = ConfigurationManager(str(self._registry.get_baseline_dir(fw_id)))
        change_logger = ChangeLogger(str(self._registry.get_log_file(fw_id)))

        return MonitoringEngine(pfsense_client, config_manager, settings, change_logger)

    def _attach_task_queue(self, engine: MonitoringEngine, fw_id: str) -> None:
        """Attach the shared task queue and Flask app to an engine if available."""
        if self._task_queue is not None:
            engine.set_task_queue(self._task_queue, fw_id)
        if self._app is not None:
            engine.set_app(self._app)
