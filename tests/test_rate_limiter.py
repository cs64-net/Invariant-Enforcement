"""Property-based tests for the RateLimiter module.

Tests Property 18 from the SSH Web Terminal design: Rate limiter correctness.
Validates that the sliding-window rate limiter correctly enforces per-key
request limits and failure tracking.
"""

import time
from unittest.mock import patch

from hypothesis import given, settings, HealthCheck, assume
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

st_user_id = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
    min_size=1,
    max_size=12,
)

st_fw_id = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789_-"),
    min_size=1,
    max_size=12,
)


# ---------------------------------------------------------------------------
# Property 18: Rate limiter correctness
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 18: Rate limiter correctness
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None)
def test_ws_connect_allows_at_most_10_per_minute(user_id, fw_id):
    """The rate limiter SHALL allow at most 10 WebSocket connection attempts
    per minute per user per firewall. The 11th attempt SHALL be denied with
    retry_after > 0.

    **Validates: Requirements 11.1, 11.2, 11.3**
    """
    limiter = RateLimiter()
    key = f"ws_connect:{user_id}:{fw_id}"

    # First 10 requests must be allowed
    for i in range(10):
        allowed, retry_after = limiter.check(key, max_requests=10, window_seconds=60)
        assert allowed is True, f"Request {i + 1} should be allowed"
        assert retry_after is None

    # 11th request must be denied
    allowed, retry_after = limiter.check(key, max_requests=10, window_seconds=60)
    assert allowed is False, "11th request should be denied"
    assert retry_after is not None and retry_after > 0


# Feature: ssh-web-terminal, Property 18: Rate limiter correctness
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None)
def test_ssh_fail_allows_at_most_5_per_5_minutes(user_id, fw_id):
    """The rate limiter SHALL allow at most 5 failed SSH connection attempts
    per 5 minutes per user per firewall. The 6th failure SHALL be denied
    with retry_after > 0.

    **Validates: Requirements 11.1, 11.2, 11.3**
    """
    limiter = RateLimiter()
    key = f"ssh_fail:{user_id}:{fw_id}"

    # First 5 failures must be allowed
    for i in range(5):
        allowed, retry_after = limiter.record_failure(key, max_failures=5, window_seconds=300)
        assert allowed is True, f"Failure {i + 1} should be allowed"
        assert retry_after is None

    # 6th failure must be denied
    allowed, retry_after = limiter.record_failure(key, max_failures=5, window_seconds=300)
    assert allowed is False, "6th failure should be denied"
    assert retry_after is not None and retry_after > 0


# Feature: ssh-web-terminal, Property 18: Rate limiter correctness
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None)
def test_exceeded_limit_retry_after_is_positive(user_id, fw_id):
    """When a rate limit is exceeded, the response SHALL include a positive
    retry_after value indicating when the user may retry.

    **Validates: Requirements 11.1, 11.2, 11.3**
    """
    limiter = RateLimiter()
    key = f"ws_connect:{user_id}:{fw_id}"

    # Exhaust the limit
    for _ in range(10):
        limiter.check(key, max_requests=10, window_seconds=60)

    # All subsequent attempts must return retry_after > 0
    for _ in range(5):
        allowed, retry_after = limiter.check(key, max_requests=10, window_seconds=60)
        assert allowed is False
        assert isinstance(retry_after, int)
        assert retry_after > 0


# Feature: ssh-web-terminal, Property 18: Rate limiter correctness
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    max_requests=st.integers(min_value=1, max_value=20),
    window_seconds=st.integers(min_value=1, max_value=600),
)
@settings(max_examples=100, deadline=None)
def test_generic_limit_enforced(user_id, fw_id, max_requests, window_seconds):
    """For any max_requests and window_seconds, the rate limiter SHALL allow
    exactly max_requests calls and deny the next one with retry_after > 0.

    **Validates: Requirements 11.1, 11.2, 11.3**
    """
    limiter = RateLimiter()
    key = f"ws_connect:{user_id}:{fw_id}"

    for i in range(max_requests):
        allowed, retry_after = limiter.check(key, max_requests=max_requests, window_seconds=window_seconds)
        assert allowed is True, f"Request {i + 1}/{max_requests} should be allowed"
        assert retry_after is None

    # Next request must be denied
    allowed, retry_after = limiter.check(key, max_requests=max_requests, window_seconds=window_seconds)
    assert allowed is False
    assert retry_after is not None and retry_after > 0


# Feature: ssh-web-terminal, Property 18: Rate limiter correctness
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None)
def test_different_keys_are_independent(user_id, fw_id):
    """Rate limits for different keys SHALL be tracked independently.
    Exhausting the limit on one key SHALL NOT affect another key.

    **Validates: Requirements 11.1, 11.2, 11.3**
    """
    limiter = RateLimiter()
    key_ws = f"ws_connect:{user_id}:{fw_id}"
    key_ssh = f"ssh_fail:{user_id}:{fw_id}"

    # Exhaust ws_connect limit
    for _ in range(10):
        limiter.check(key_ws, max_requests=10, window_seconds=60)

    # ws_connect should be denied
    allowed_ws, _ = limiter.check(key_ws, max_requests=10, window_seconds=60)
    assert allowed_ws is False

    # ssh_fail should still be allowed (independent key)
    allowed_ssh, retry_after = limiter.record_failure(key_ssh, max_failures=5, window_seconds=300)
    assert allowed_ssh is True
    assert retry_after is None


# Feature: ssh-web-terminal, Property 18: Rate limiter correctness
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None)
def test_window_expiry_resets_limit(user_id, fw_id):
    """After the sliding window expires, previously denied requests SHALL
    be allowed again.

    **Validates: Requirements 11.1, 11.2, 11.3**
    """
    limiter = RateLimiter()
    key = f"ws_connect:{user_id}:{fw_id}"
    window = 60

    # Use a fake monotonic clock to control time
    fake_time = [0.0]

    def mock_monotonic():
        return fake_time[0]

    with patch("dcm_pfsense_apt_manager.core.rate_limiter.time.monotonic", side_effect=mock_monotonic):
        # Exhaust the limit at t=0
        for _ in range(10):
            allowed, _ = limiter.check(key, max_requests=10, window_seconds=window)
            assert allowed is True

        # Denied at t=0
        allowed, _ = limiter.check(key, max_requests=10, window_seconds=window)
        assert allowed is False

        # Advance past the window
        fake_time[0] = window + 1

        # Should be allowed again
        allowed, retry_after = limiter.check(key, max_requests=10, window_seconds=window)
        assert allowed is True
        assert retry_after is None
