"""
Property-based tests for HealthCheckCache.

Tests Properties 1, 2, 3, 4, 9, 10, 12 from the background-health-checks design.
Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

import time
import threading

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.health_check_cache import (
    HealthCheckCache,
    HealthCheckResult,
)

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

STATUSES = ["online", "offline", "error", "pending"]
CHECK_TYPES = ["ssh", "http"]


def st_fw_id():
    """Generate a short firewall ID."""
    return st.text(
        alphabet="abcdefghijklmnopqrstuvwxyz0123456789",
        min_size=2,
        max_size=10,
    )


def st_check_type():
    return st.sampled_from(CHECK_TYPES)


def st_health_check_result():
    """Generate a random HealthCheckResult."""
    return st.builds(
        HealthCheckResult,
        status=st.sampled_from(STATUSES),
        timestamp=st.floats(min_value=1_000_000_000.0, max_value=2_000_000_000.0),
        error=st.one_of(st.none(), st.text(min_size=1, max_size=50)),
        extra=st.one_of(
            st.none(),
            st.fixed_dictionaries({"port": st.integers(min_value=1, max_value=65535)}),
        ),
    )


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 1: Cache store/retrieve round-trip
# ---------------------------------------------------------------------------


class TestCacheStoreRetrieveRoundTrip:
    """
    **Validates: Requirements 2.1**

    For any firewall ID, check type, and valid HealthCheckResult, storing
    the result and then retrieving it should return an equivalent result.
    """

    @given(
        fw_id=st_fw_id(),
        check_type=st_check_type(),
        result=st_health_check_result(),
    )
    @settings(max_examples=100)
    def test_store_retrieve_round_trip(self, fw_id, check_type, result):
        # Feature: background-health-checks, Property 1: Cache store/retrieve round-trip
        cache = HealthCheckCache()
        cache.update(fw_id, check_type, result)

        retrieved = cache.get(fw_id)
        assert retrieved is not None
        assert check_type in retrieved

        r = retrieved[check_type]
        assert r.status == result.status
        assert r.timestamp == result.timestamp
        assert r.error == result.error
        assert r.extra == result.extra


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 2: Cooldown activation and check skipping
# ---------------------------------------------------------------------------


class TestCooldownActivation:
    """
    **Validates: Requirements 3.1, 3.3, 4.1, 4.2**

    When a check fails and set_cooldown is called with a positive cooldown
    duration, is_in_cooldown should return True, and the cached result
    should remain the failure result until the cooldown expires.
    """

    @given(
        fw_id=st_fw_id(),
        check_type=st_check_type(),
        cooldown_seconds=st.floats(min_value=10.0, max_value=600.0),
    )
    @settings(max_examples=100)
    def test_cooldown_activation_and_skipping(self, fw_id, check_type, cooldown_seconds):
        # Feature: background-health-checks, Property 2: Cooldown activation and check skipping
        cache = HealthCheckCache()

        # Simulate a failed check
        failure = HealthCheckResult(
            status="offline",
            timestamp=time.time(),
            error="Connection refused",
        )
        cache.update(fw_id, check_type, failure)
        cache.set_cooldown(fw_id, check_type, cooldown_seconds)

        # Cooldown should be active
        assert cache.is_in_cooldown(fw_id, check_type) is True

        # Cached result should still be the failure
        retrieved = cache.get(fw_id)
        assert retrieved is not None
        assert retrieved[check_type].status == "offline"
        assert retrieved[check_type].error == "Connection refused"


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 3: Cooldown reset on success
# ---------------------------------------------------------------------------


class TestCooldownReset:
    """
    **Validates: Requirements 3.4, 4.3**

    For any firewall/check-type in cooldown, calling clear_cooldown should
    cause is_in_cooldown to return False.
    """

    @given(
        fw_id=st_fw_id(),
        check_type=st_check_type(),
        cooldown_seconds=st.floats(min_value=10.0, max_value=600.0),
    )
    @settings(max_examples=100)
    def test_cooldown_reset_on_success(self, fw_id, check_type, cooldown_seconds):
        # Feature: background-health-checks, Property 3: Cooldown reset on success
        cache = HealthCheckCache()

        # Set up a cooldown
        cache.set_cooldown(fw_id, check_type, cooldown_seconds)
        assert cache.is_in_cooldown(fw_id, check_type) is True

        # Clear the cooldown (simulating a successful check)
        cache.clear_cooldown(fw_id, check_type)
        assert cache.is_in_cooldown(fw_id, check_type) is False


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 4: Per-firewall cooldown isolation
# ---------------------------------------------------------------------------


class TestPerFirewallCooldownIsolation:
    """
    **Validates: Requirements 3.5**

    Setting a cooldown on one firewall should not affect the cooldown state
    of another firewall.
    """

    @given(
        fw_a=st_fw_id(),
        fw_b=st_fw_id(),
        check_type=st_check_type(),
        cooldown_seconds=st.floats(min_value=10.0, max_value=600.0),
    )
    @settings(max_examples=100)
    def test_per_firewall_cooldown_isolation(self, fw_a, fw_b, check_type, cooldown_seconds):
        # Feature: background-health-checks, Property 4: Per-firewall cooldown isolation
        assume(fw_a != fw_b)

        cache = HealthCheckCache()

        # Set cooldown only on fw_a
        cache.set_cooldown(fw_a, check_type, cooldown_seconds)

        # fw_a should be in cooldown, fw_b should not
        assert cache.is_in_cooldown(fw_a, check_type) is True
        assert cache.is_in_cooldown(fw_b, check_type) is False


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 9: Age calculation accuracy
# ---------------------------------------------------------------------------


class TestAgeCalculationAccuracy:
    """
    **Validates: Requirements 2.5**

    For any cached HealthCheckResult with a known timestamp, the age_seconds
    field in the API response should be approximately current_time - timestamp
    and always non-negative.
    """

    @given(
        fw_id=st_fw_id(),
        check_type=st_check_type(),
        age_offset=st.floats(min_value=0.0, max_value=3600.0),
    )
    @settings(max_examples=100)
    def test_age_calculation_accuracy(self, fw_id, check_type, age_offset):
        # Feature: background-health-checks, Property 9: Age calculation accuracy
        cache = HealthCheckCache()

        # Create a result with a timestamp in the past
        ts = time.time() - age_offset
        result = HealthCheckResult(status="online", timestamp=ts)
        cache.update(fw_id, check_type, result)

        response = cache.to_api_response(fw_id)
        check_response = response.get(check_type, {})

        age_seconds = check_response.get("age_seconds")
        assert age_seconds is not None
        assert age_seconds >= 0

        # Age should be approximately age_offset (within 2s tolerance for execution)
        assert abs(age_seconds - age_offset) < 2.0, (
            f"age_seconds={age_seconds} but expected ~{age_offset}"
        )


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 10: Thread-safe concurrent cache access
# ---------------------------------------------------------------------------


class TestThreadSafeConcurrentAccess:
    """
    **Validates: Requirements 2.2, 2.4**

    For N threads concurrently writing results and M threads concurrently
    reading, no read should return a partially-updated or corrupted result,
    and after all writes complete, every written result should be retrievable.
    """

    @given(
        fw_ids=st.lists(st_fw_id(), min_size=2, max_size=8, unique=True),
        check_type=st_check_type(),
    )
    @settings(max_examples=100)
    def test_thread_safe_concurrent_access(self, fw_ids, check_type):
        # Feature: background-health-checks, Property 10: Thread-safe concurrent cache access
        cache = HealthCheckCache()
        errors = []
        barrier = threading.Barrier(len(fw_ids) * 2)  # writers + readers

        def writer(fw_id):
            try:
                barrier.wait(timeout=5)
                result = HealthCheckResult(
                    status="online",
                    timestamp=time.time(),
                    error=None,
                    extra={"fw_id": fw_id},
                )
                cache.update(fw_id, check_type, result)
            except Exception as e:
                errors.append(e)

        def reader(fw_id):
            try:
                barrier.wait(timeout=5)
                # Read may return None (not yet written) or a valid result
                retrieved = cache.get(fw_id)
                if retrieved is not None and check_type in retrieved:
                    r = retrieved[check_type]
                    # Must not be corrupted — status should be a valid string
                    assert isinstance(r.status, str)
                    assert r.status in ("online", "offline", "error", "pending")
            except Exception as e:
                errors.append(e)

        threads = []
        for fw_id in fw_ids:
            threads.append(threading.Thread(target=writer, args=(fw_id,)))
            threads.append(threading.Thread(target=reader, args=(fw_id,)))

        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert not errors, f"Thread errors: {errors}"

        # After all writes, every result should be retrievable
        for fw_id in fw_ids:
            retrieved = cache.get(fw_id)
            assert retrieved is not None, f"Missing result for {fw_id}"
            assert check_type in retrieved
            assert retrieved[check_type].status == "online"
            assert retrieved[check_type].extra == {"fw_id": fw_id}


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 12: Removed firewall cache cleanup
# ---------------------------------------------------------------------------


class TestRemovedFirewallCacheCleanup:
    """
    **Validates: Requirements 1.3**

    For any firewall ID with cached results and cooldown state, calling
    remove(fw_id) should cause get(fw_id) to return None and
    is_in_cooldown(fw_id, check_type) to return False for all check types.
    """

    @given(
        fw_id=st_fw_id(),
        cooldown_seconds=st.floats(min_value=10.0, max_value=600.0),
    )
    @settings(max_examples=100)
    def test_removed_firewall_cache_cleanup(self, fw_id, cooldown_seconds):
        # Feature: background-health-checks, Property 12: Removed firewall cache cleanup
        cache = HealthCheckCache()

        # Populate cache with results and cooldowns for both check types
        for ct in CHECK_TYPES:
            result = HealthCheckResult(
                status="offline",
                timestamp=time.time(),
                error="test error",
            )
            cache.update(fw_id, ct, result)
            cache.set_cooldown(fw_id, ct, cooldown_seconds)

        # Verify data exists
        assert cache.get(fw_id) is not None
        for ct in CHECK_TYPES:
            assert cache.is_in_cooldown(fw_id, ct) is True

        # Remove the firewall
        cache.remove(fw_id)

        # All data should be gone
        assert cache.get(fw_id) is None
        for ct in CHECK_TYPES:
            assert cache.is_in_cooldown(fw_id, ct) is False
