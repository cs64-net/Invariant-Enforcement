"""
Health Check Scheduler for DCM Pfsense APT Manager.

Runs SSH and HTTP health checks for all registered firewalls on a
configurable background timer.  Results are written to the shared
HealthCheckCache so every API consumer reads from cache instead of
triggering live network checks.

Follows the daemon-thread pattern from MonitoringEngine.
"""

import logging
import socket
import ssl
import threading
import time
import urllib.request
from typing import Callable, Optional

from .health_check_cache import HealthCheckCache, HealthCheckResult
from .firewall_registry import FirewallRegistry
from .settings_manager import Settings

logger = logging.getLogger(__name__)


class HealthCheckScheduler:
    """Background scheduler that periodically checks SSH and HTTP
    connectivity for every registered firewall."""

    def __init__(
        self,
        registry: FirewallRegistry,
        cache: HealthCheckCache,
        get_fw_settings: Callable[[str], Settings],
        default_interval: int = 30,
        default_cooldown: int = 60,
        task_queue=None,
    ):
        self._registry = registry
        self._cache = cache
        self._get_fw_settings = get_fw_settings
        self._default_interval = default_interval
        self._default_cooldown = default_cooldown
        self._task_queue = task_queue
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the background scheduler daemon thread."""
        if self._thread and self._thread.is_alive():
            logger.warning("Health check scheduler already running")
            return

        self._stop_event.clear()
        self._wake_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop_safe,
            daemon=True,
            name="HealthCheckScheduler",
        )
        self._thread.start()
        logger.info("Health check scheduler started")

    def stop(self) -> None:
        """Signal the scheduler to stop and wait for the thread to join."""
        self._stop_event.set()
        self._wake_event.set()  # Interrupt any sleep so thread exits promptly
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=10)
            if self._thread.is_alive():
                logger.warning("Health check scheduler thread did not exit within 10s")
            else:
                logger.info("Health check scheduler stopped cleanly")
        self._thread = None

    def is_running(self) -> bool:
        """Return True if the scheduler thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    def notify(self) -> None:
        """Wake the scheduler immediately so it picks up new firewalls.

        If the scheduler thread is not running (e.g. after a factory reset),
        automatically restart it so health checks resume.
        """
        if not self._thread or not self._thread.is_alive():
            logger.info("Health check scheduler not running — auto-restarting")
            self.start()
        else:
            self._wake_event.set()

    def _run_loop_safe(self) -> None:
        """Resilient wrapper that restarts _run_loop on unexpected crashes."""
        while not self._stop_event.is_set():
            try:
                self._run_loop()
            except Exception:
                logger.exception(
                    "Health check scheduler crashed unexpectedly, restarting in 5s"
                )
                if self._stop_event.wait(timeout=5):
                    break

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def _run_loop(self) -> None:
        """Iterate all registered firewalls, run checks, sleep for interval."""
        logger.info("Health check scheduler loop started")

        while not self._stop_event.is_set():
            interval = self._default_interval

            try:
                firewalls = self._registry.list_firewalls()
            except Exception:
                logger.exception("Failed to list firewalls, retrying next cycle")
                if self._stop_event.wait(timeout=interval):
                    break
                continue

            logger.debug("Health check cycle: %d firewall(s) to check", len(firewalls))

            for fw in firewalls:
                if self._stop_event.is_set():
                    break

                fw_id = fw.id
                try:
                    settings = self._get_fw_settings(fw_id)
                except Exception:
                    logger.warning(
                        "Could not load settings for firewall %s, skipping",
                        fw_id,
                    )
                    continue

                # Read per-fw interval/cooldown (changes take effect each cycle)
                interval = getattr(settings, "health_check_interval", self._default_interval)
                cooldown = getattr(settings, "health_check_ssh_cooldown", self._default_cooldown)

                host = self._resolve_host(settings)
                web_port = self._resolve_web_port(settings)
                ssh_port = settings.ssh_port or 22

                logger.debug(
                    "[%s] Checking host=%s ssh_port=%d web_port=%s interval=%ds cooldown=%ds",
                    fw_id, host, ssh_port, web_port, interval, cooldown,
                )

                # --- SSH check ---
                try:
                    if self._cache.is_in_cooldown(fw_id, "ssh"):
                        logger.debug("[%s] SSH check skipped (cooldown active)", fw_id)
                    else:
                        ssh_result = self._check_ssh(host, ssh_port)
                        self._cache.update(fw_id, "ssh", ssh_result)
                        if ssh_result.status in ("offline", "error"):
                            logger.info("[%s] SSH check FAILED: %s", fw_id, ssh_result.error)
                            self._cache.set_cooldown(fw_id, "ssh", cooldown)
                        else:
                            logger.info("[%s] SSH check OK (port %d)", fw_id, ssh_port)
                            self._cache.clear_cooldown(fw_id, "ssh")
                        self._log_health_check(fw_id, "ssh", ssh_result)
                except Exception:
                    logger.exception(
                        "Unexpected error during SSH check for %s", fw_id
                    )

                # --- HTTP check ---
                try:
                    if self._cache.is_in_cooldown(fw_id, "http"):
                        logger.debug("[%s] HTTP check skipped (cooldown active)", fw_id)
                    else:
                        http_result = self._check_http(host, web_port)
                        self._cache.update(fw_id, "http", http_result)
                        if http_result.status in ("offline", "error"):
                            logger.info("[%s] HTTP check FAILED: %s", fw_id, http_result.error)
                            self._cache.set_cooldown(fw_id, "http", cooldown)
                        else:
                            proto = http_result.extra.get("protocol", "?") if http_result.extra else "?"
                            logger.info("[%s] HTTP check OK (%s)", fw_id, proto)
                            self._cache.clear_cooldown(fw_id, "http")
                        self._log_health_check(fw_id, "http", http_result)
                except Exception:
                    logger.exception(
                        "Unexpected error during HTTP check for %s", fw_id
                    )

            # Sleep for the interval, but wake immediately if notified or stopped.
            # We use _wake_event.wait() as the sleep so notify() interrupts it.
            self._wake_event.clear()
            self._wake_event.wait(timeout=interval)
            if self._stop_event.is_set():
                break
            if self._wake_event.is_set():
                self._wake_event.clear()
                logger.info("Health check scheduler woken early (new firewall added)")

        logger.info("Health check scheduler loop exited")

    # ------------------------------------------------------------------
    # Task queue logging
    # ------------------------------------------------------------------

    def _log_health_check(self, fw_id: str, check_type: str, result: HealthCheckResult) -> None:
        """Record health checks in the task queue and failed ones in the activity log.

        ALL checks (pass and fail) are logged to the task queue so they
        appear in the Task Queue UI.  Only FAILED checks are written to
        the per-firewall activity log to keep it clean.
        """
        success = result.status == "online"

        detail = {
            "check_type": check_type,
            "status": result.status,
        }
        if result.error:
            detail["error"] = result.error
        if result.extra:
            detail.update(result.extra)

        # Log ALL checks to task queue
        if self._task_queue is not None:
            try:
                from .task_queue import TaskType
                self._task_queue.record_completed(
                    TaskType.HEALTH_CHECK,
                    fw_id,
                    success=success,
                    result=detail,
                    error=result.error if not success else None,
                )
            except Exception:
                logger.debug("Failed to log health check to task queue", exc_info=True)

        # Log only FAILED checks to per-firewall activity log
        if not success:
            try:
                from .change_logger import ChangeLogger, LogEntry
                from datetime import datetime
                log_file = self._registry.get_log_file(fw_id)
                change_logger = ChangeLogger(str(log_file))
                entry = LogEntry(
                    timestamp=datetime.utcnow(),
                    event_type="error",
                    details={
                        "error_type": "HealthCheckFailure",
                        "error_message": result.error or f"{check_type.upper()} check failed",
                        "context": f"Health check ({check_type.upper()}) unreachable",
                        "check_type": check_type,
                        "status": result.status,
                    },
                    severity="warning",
                )
                change_logger._write_entry(entry)
            except Exception:
                logger.debug("Failed to log health check to activity log", exc_info=True)

    # ------------------------------------------------------------------
    # Check implementations (replicate existing fw_routes logic)
    # ------------------------------------------------------------------

    @staticmethod
    def _check_ssh(host: str, port: int) -> HealthCheckResult:
        """TCP socket connect — same logic as existing ``fw_check_ssh``."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return HealthCheckResult(
                    status="online",
                    timestamp=time.time(),
                    error=None,
                    extra={"port": port},
                )
            return HealthCheckResult(
                status="offline",
                timestamp=time.time(),
                error=f"Port {port} not reachable",
                extra={"port": port},
            )
        except Exception as exc:
            return HealthCheckResult(
                status="error",
                timestamp=time.time(),
                error=str(exc),
                extra={"port": port},
            )

    @staticmethod
    def _check_http(host: str, port: Optional[int] = None) -> HealthCheckResult:
        """HTTPS-then-HTTP HEAD — same logic as existing ``fw_check_http``."""
        host_with_port = f"{host}:{port}" if port else host
        # Try HTTPS first
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            url = f"https://{host_with_port}/"
            req = urllib.request.Request(url, method="HEAD")
            with urllib.request.urlopen(req, timeout=5, context=ctx) as response:
                return HealthCheckResult(
                    status="online",
                    timestamp=time.time(),
                    error=None,
                    extra={"protocol": "HTTPS", "response_code": response.status},
                )
        except Exception:
            pass

        # Fall back to HTTP
        try:
            url = f"http://{host_with_port}/"
            req = urllib.request.Request(url, method="HEAD")
            with urllib.request.urlopen(req, timeout=5) as response:
                return HealthCheckResult(
                    status="online",
                    timestamp=time.time(),
                    error=None,
                    extra={"protocol": "HTTP", "response_code": response.status},
                )
        except Exception:
            pass

        return HealthCheckResult(
            status="offline",
            timestamp=time.time(),
            error="Could not connect via HTTP/HTTPS",
        )

    # ------------------------------------------------------------------
    # Host resolution
    # ------------------------------------------------------------------

    @staticmethod
    def _resolve_host(settings: Settings) -> str:
        """Strip protocol prefix and port suffix from ``pfsense_host``.

        Examples:
            "https://192.168.1.1:8443" -> "192.168.1.1"
            "http://fw.example.com"    -> "fw.example.com"
            "10.0.0.1"                 -> "10.0.0.1"
        """
        host = settings.pfsense_host
        # Strip protocol prefix
        for prefix in ("https://", "http://"):
            if host.lower().startswith(prefix):
                host = host[len(prefix):]
                break
        # Strip trailing slash
        host = host.rstrip("/")
        # Strip port suffix (e.g. ":8443")
        if ":" in host:
            host = host.split(":")[0]
        return host

    @staticmethod
    def _resolve_web_port(settings: Settings) -> Optional[int]:
        """Extract the web port from ``pfsense_host`` if present.

        Examples:
            "https://192.168.1.1:8443" -> 8443
            "http://fw.example.com"    -> None
            "10.0.0.1:443"            -> 443
        """
        host = settings.pfsense_host
        for prefix in ("https://", "http://"):
            if host.lower().startswith(prefix):
                host = host[len(prefix):]
                break
        host = host.rstrip("/")
        if ":" in host:
            try:
                return int(host.split(":")[-1])
            except ValueError:
                pass
        return None
