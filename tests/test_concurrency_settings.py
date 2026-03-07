"""
Property-based tests for concurrency settings in SettingsManager.

Tests Properties 9 and 17 from the backend-concurrency-scaling design document.
Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

import json
import os
import tempfile
import threading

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
    os.unlink(path)  # manager will create parent dir / file on first save
    return SettingsManager(config_file=path)


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 9: Settings validation rejects out-of-range values
# ---------------------------------------------------------------------------


class TestSettingsValidationRejectsOutOfRange:
    """
    **Validates: Requirements 3.4**

    For any integer value below the defined minimum or above the defined
    maximum for max_workers, max_queue_size, or task_timeout, the settings
    manager should reject the update and raise SettingsValidationError,
    leaving the existing settings unchanged.
    """

    @given(
        bad_workers=st.one_of(
            st.integers(max_value=0),
            st.integers(min_value=33),
        ),
    )
    @settings(max_examples=100)
    def test_invalid_max_workers_rejected(self, bad_workers):
        """Out-of-range max_workers raises SettingsValidationError."""
        mgr = make_settings_manager()
        # Save valid defaults first
        original = Settings()
        mgr.save_settings(original)

        invalid = Settings(max_workers=bad_workers)
        with pytest.raises(SettingsValidationError):
            mgr.save_settings(invalid)

        # Existing settings on disk must be unchanged
        loaded = mgr.load_settings()
        assert loaded.max_workers == original.max_workers

    @given(
        bad_queue=st.one_of(
            st.integers(max_value=9),
            st.integers(min_value=1001),
        ),
    )
    @settings(max_examples=100)
    def test_invalid_max_queue_size_rejected(self, bad_queue):
        """Out-of-range max_queue_size raises SettingsValidationError."""
        mgr = make_settings_manager()
        original = Settings()
        mgr.save_settings(original)

        invalid = Settings(max_queue_size=bad_queue)
        with pytest.raises(SettingsValidationError):
            mgr.save_settings(invalid)

        loaded = mgr.load_settings()
        assert loaded.max_queue_size == original.max_queue_size

    @given(
        bad_timeout=st.one_of(
            st.integers(max_value=29),
            st.integers(min_value=3601),
        ),
    )
    @settings(max_examples=100)
    def test_invalid_task_timeout_rejected(self, bad_timeout):
        """Out-of-range task_timeout raises SettingsValidationError."""
        mgr = make_settings_manager()
        original = Settings()
        mgr.save_settings(original)

        invalid = Settings(task_timeout=bad_timeout)
        with pytest.raises(SettingsValidationError):
            mgr.save_settings(invalid)

        loaded = mgr.load_settings()
        assert loaded.task_timeout == original.task_timeout


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 17: Concurrent settings writes produce valid file
# ---------------------------------------------------------------------------


class TestConcurrentSettingsWritesProduceValidFile:
    """
    **Validates: Requirements 7.4**

    For any N concurrent writes via SettingsManager, the resulting settings
    file should always be valid JSON representing a complete Settings object
    (no partial writes or corruption).
    """

    @given(
        n_threads=st.integers(min_value=2, max_value=10),
        workers_values=st.lists(
            st.integers(min_value=1, max_value=32), min_size=10, max_size=10
        ),
        queue_values=st.lists(
            st.integers(min_value=10, max_value=1000), min_size=10, max_size=10
        ),
        timeout_values=st.lists(
            st.integers(min_value=30, max_value=3600), min_size=10, max_size=10
        ),
    )
    @settings(max_examples=100)
    def test_concurrent_writes_produce_valid_json(
        self, n_threads, workers_values, queue_values, timeout_values
    ):
        """N concurrent writes always produce valid JSON with complete Settings."""
        mgr = make_settings_manager()
        # Save initial valid settings so the file exists
        mgr.save_settings(Settings())

        errors = []
        barrier = threading.Barrier(n_threads)

        def writer(idx):
            try:
                barrier.wait(timeout=5)
                s = Settings(
                    max_workers=workers_values[idx % len(workers_values)],
                    max_queue_size=queue_values[idx % len(queue_values)],
                    task_timeout=timeout_values[idx % len(timeout_values)],
                )
                mgr.save_settings(s)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        # The file must be valid JSON and loadable as Settings
        with open(mgr.config_file, "r") as f:
            data = json.load(f)  # must not raise

        assert "concurrency" in data
        loaded = mgr.load_settings()
        # Loaded values must be within valid ranges
        assert 1 <= loaded.max_workers <= 32
        assert 10 <= loaded.max_queue_size <= 1000
        assert 30 <= loaded.task_timeout <= 3600
