"""
In-memory token-bucket rate limiter for SSH terminal endpoints.

Provides per-key rate limiting for WebSocket connection attempts and
SSH failure tracking. Thread-safe via threading.Lock.

Rate Limiter Keys (from design):
  - WebSocket connections: ws_connect:{user_id}:{fw_id} — 10/minute
  - SSH failures: ssh_fail:{user_id}:{fw_id} — 5/5 minutes
"""

import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class _Bucket:
    """Tracks request timestamps within a sliding window for a single key."""

    timestamps: List[float] = field(default_factory=list)


class RateLimiter:
    """Per-key rate limiter using token bucket algorithm.

    Uses a sliding-window approach: each call records a timestamp, and
    only timestamps within the current window are counted against the limit.
    """

    def __init__(self) -> None:
        self._buckets: Dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def check(
        self, key: str, max_requests: int, window_seconds: int
    ) -> Tuple[bool, Optional[int]]:
        """Check whether a request is allowed under the rate limit.

        Args:
            key: Unique identifier (e.g. ``ws_connect:{user_id}:{fw_id}``).
            max_requests: Maximum number of requests allowed in the window.
            window_seconds: Length of the sliding window in seconds.

        Returns:
            ``(allowed, retry_after)`` where *retry_after* is ``None`` when
            allowed, or the number of seconds until the next request will be
            permitted.
        """
        with self._lock:
            now = time.monotonic()
            bucket = self._buckets.setdefault(key, _Bucket())
            cutoff = now - window_seconds

            # Prune expired timestamps
            bucket.timestamps = [t for t in bucket.timestamps if t > cutoff]

            if len(bucket.timestamps) < max_requests:
                bucket.timestamps.append(now)
                return True, None

            # Limit exceeded — calculate retry_after from oldest relevant ts
            oldest = bucket.timestamps[0]
            retry_after = int(oldest + window_seconds - now) + 1
            return False, max(retry_after, 1)

    def record_failure(
        self, key: str, max_failures: int, window_seconds: int
    ) -> Tuple[bool, Optional[int]]:
        """Record a failure event and check whether the failure limit is exceeded.

        Semantically identical to :meth:`check` but intended for tracking
        SSH authentication failures on a separate key namespace.

        Args:
            key: Unique identifier (e.g. ``ssh_fail:{user_id}:{fw_id}``).
            max_failures: Maximum failures allowed in the window.
            window_seconds: Length of the sliding window in seconds.

        Returns:
            ``(allowed, retry_after)`` — ``allowed`` is ``True`` when the
            failure count is still within limits, ``False`` when exceeded.
        """
        return self.check(key, max_failures, window_seconds)
