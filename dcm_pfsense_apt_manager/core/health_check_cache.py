"""
Thread-safe Health Check Cache for DCM Pfsense APT Manager.

Provides a thread-safe in-memory cache of health check results (SSH and HTTP)
per firewall, shared across all user sessions. Includes per-firewall,
per-check-type cooldown tracking to prevent hammering unreachable firewalls.

Follows the same lock-protected dict pattern as EngineCache.
"""

import time
import threading
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class HealthCheckResult:
    """Result of a single health check (SSH or HTTP) for one firewall."""

    status: str  # "online", "offline", "error", "pending"
    timestamp: float  # time.time() when check completed
    error: Optional[str] = None  # Error detail when status is "offline" or "error"
    extra: Optional[Dict[str, Any]] = field(default=None)  # e.g. {"port": 22}


class HealthCheckCache:
    """
    Thread-safe cache of health check results and cooldown state.

    Stores the most recent SSH and HTTP check result for each firewall.
    All public methods acquire ``_lock`` before reading or writing internal
    state, ensuring safe concurrent access from request-handling threads
    and the background scheduler thread.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._results: Dict[str, Dict[str, HealthCheckResult]] = {}
        self._cooldowns: Dict[Tuple[str, str], float] = {}

    # ------------------------------------------------------------------
    # Result CRUD
    # ------------------------------------------------------------------

    def update(self, fw_id: str, check_type: str, result: HealthCheckResult) -> None:
        """Atomically update the cached result for a firewall/check-type."""
        with self._lock:
            if fw_id not in self._results:
                self._results[fw_id] = {}
            self._results[fw_id][check_type] = result

    def get(self, fw_id: str) -> Optional[Dict[str, HealthCheckResult]]:
        """Return cached SSH and HTTP results for a firewall, or None."""
        with self._lock:
            entry = self._results.get(fw_id)
            if entry is None:
                return None
            return dict(entry)

    def get_all(self) -> Dict[str, Dict[str, HealthCheckResult]]:
        """Return a snapshot of all cached results for all firewalls."""
        with self._lock:
            return {
                fw_id: dict(checks)
                for fw_id, checks in self._results.items()
            }

    def remove(self, fw_id: str) -> None:
        """Remove all cached results and cooldowns for a firewall."""
        with self._lock:
            self._results.pop(fw_id, None)
            keys_to_remove = [
                key for key in self._cooldowns if key[0] == fw_id
            ]
            for key in keys_to_remove:
                del self._cooldowns[key]

    # ------------------------------------------------------------------
    # Cooldown management
    # ------------------------------------------------------------------

    def set_cooldown(self, fw_id: str, check_type: str, cooldown_seconds: float) -> None:
        """Set a cooldown expiry for a specific firewall/check-type."""
        with self._lock:
            self._cooldowns[(fw_id, check_type)] = time.time() + cooldown_seconds

    def is_in_cooldown(self, fw_id: str, check_type: str) -> bool:
        """Return True if the cooldown for this firewall/check-type has not yet expired."""
        with self._lock:
            expiry = self._cooldowns.get((fw_id, check_type))
            if expiry is None:
                return False
            if time.time() >= expiry:
                del self._cooldowns[(fw_id, check_type)]
                return False
            return True

    def clear_cooldown(self, fw_id: str, check_type: str) -> None:
        """Clear the cooldown for a firewall/check-type (called on success after failure)."""
        with self._lock:
            self._cooldowns.pop((fw_id, check_type), None)

    # ------------------------------------------------------------------
    # API response formatting
    # ------------------------------------------------------------------

    def to_api_response(self, fw_id: str) -> Dict[str, Any]:
        """Format a single firewall's results for API output, including age in seconds."""
        now = time.time()
        with self._lock:
            checks = self._results.get(fw_id)
            if checks is None:
                return self._pending_response(fw_id)
            return self._format_fw_response(fw_id, checks, now)

    def to_bulk_api_response(self) -> Dict[str, Dict[str, Any]]:
        """Format all firewalls' results for the bulk API endpoint."""
        now = time.time()
        with self._lock:
            result = {}
            for fw_id, checks in self._results.items():
                result[fw_id] = self._format_fw_response(fw_id, checks, now)
            return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _format_check_result(result: HealthCheckResult, now: float) -> Dict[str, Any]:
        """Format a single HealthCheckResult for JSON output."""
        if result.status == "pending" or result.timestamp == 0:
            return {
                "status": "pending",
                "timestamp": None,
                "age_seconds": None,
                "error": None,
            }

        age = max(0.0, now - result.timestamp)
        ts_str = datetime.fromtimestamp(result.timestamp, tz=timezone.utc).isoformat()

        response: Dict[str, Any] = {
            "status": result.status,
            "timestamp": ts_str,
            "age_seconds": round(age, 1),
            "error": result.error,
        }
        if result.extra:
            response.update(result.extra)
        return response

    @staticmethod
    def _pending_response(fw_id: str) -> Dict[str, Any]:
        """Return a pending response when no results are cached."""
        pending = {
            "status": "pending",
            "timestamp": None,
            "age_seconds": None,
            "error": None,
        }
        return {
            "fw_id": fw_id,
            "ssh": dict(pending),
            "http": dict(pending),
        }

    @staticmethod
    def _format_fw_response(
        fw_id: str,
        checks: Dict[str, HealthCheckResult],
        now: float,
    ) -> Dict[str, Any]:
        """Format a firewall's check results dict for API output."""
        pending = {
            "status": "pending",
            "timestamp": None,
            "age_seconds": None,
            "error": None,
        }
        response: Dict[str, Any] = {"fw_id": fw_id}
        for check_type in ("ssh", "http"):
            result = checks.get(check_type)
            if result is None:
                response[check_type] = dict(pending)
            else:
                response[check_type] = HealthCheckCache._format_check_result(result, now)
        return response
