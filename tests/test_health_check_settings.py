"""
Property-based tests for health check settings in SettingsManager.

Feature: background-health-checks, Property 5: Health check settings validation

Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

import os
import tempfile

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.settings_manager import (
    Settings,
    SettingsManager,
    SettingsValidationError,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_settings_manager() -> SettingsManager:
    """Create a SettingsManager backed by a unique temporary config file."""
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    os.unlink(path)
    return SettingsManager(config_file=path)


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 5: Health check settings validation
# ---------------------------------------------------------------------------


class TestHealthCheckSettingsValidation:
    """
    **Validates: Requirements 5.2, 5.5**

    For any integer value outside the range [10, 600] for either
    health_check_interval or health_check_ssh_cooldown, the SettingsManager
    should reject the update and raise SettingsValidationError, leaving the
    existing settings unchanged. For any value within [10, 600], validation
    should pass.
    """

    @given(
        bad_interval=st.one_of(
            st.integers(max_value=9),
            st.integers(min_value=601),
        ),
    )
    @settings(max_examples=100)
    def test_invalid_health_check_interval_rejected(self, bad_interval):
        """Out-of-range health_check_interval raises SettingsValidationError."""
        mgr = make_settings_manager()
        original = Settings()
        mgr.save_settings(original)

        invalid = Settings(health_check_interval=bad_interval)
        with pytest.raises(SettingsValidationError):
            mgr.save_settings(invalid)

        loaded = mgr.load_settings()
        assert loaded.health_check_interval == original.health_check_interval

    @given(
        bad_cooldown=st.one_of(
            st.integers(max_value=9),
            st.integers(min_value=601),
        ),
    )
    @settings(max_examples=100)
    def test_invalid_health_check_ssh_cooldown_rejected(self, bad_cooldown):
        """Out-of-range health_check_ssh_cooldown raises SettingsValidationError."""
        mgr = make_settings_manager()
        original = Settings()
        mgr.save_settings(original)

        invalid = Settings(health_check_ssh_cooldown=bad_cooldown)
        with pytest.raises(SettingsValidationError):
            mgr.save_settings(invalid)

        loaded = mgr.load_settings()
        assert loaded.health_check_ssh_cooldown == original.health_check_ssh_cooldown

    @given(
        valid_interval=st.integers(min_value=10, max_value=600),
        valid_cooldown=st.integers(min_value=10, max_value=600),
    )
    @settings(max_examples=100)
    def test_valid_health_check_settings_accepted(self, valid_interval, valid_cooldown):
        """Values within [10, 600] for both settings pass validation."""
        mgr = make_settings_manager()

        valid = Settings(
            health_check_interval=valid_interval,
            health_check_ssh_cooldown=valid_cooldown,
        )
        mgr.save_settings(valid)

        loaded = mgr.load_settings()
        assert loaded.health_check_interval == valid_interval
        assert loaded.health_check_ssh_cooldown == valid_cooldown
