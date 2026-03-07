"""
Thread safety property-based tests for backend-concurrency-scaling.

Property 16: Concurrent log writes produce valid entries — N threads writing
concurrently produce N complete valid JSON lines.

Uses hypothesis with @settings(max_examples=100).
"""

import json
import tempfile
import threading

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.change_logger import ChangeLogger


# ---------------------------------------------------------------------------
# Hypothesis strategies
# ---------------------------------------------------------------------------

event_types = st.sampled_from(["change_detected", "enforcement", "error", "baseline_update"])
severities = st.sampled_from(["info", "warning", "critical"])

log_entry_data = st.fixed_dictionaries({
    "event_type": event_types,
    "severity": severities,
    "context": st.text(min_size=1, max_size=50),
})


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 16: Concurrent log writes
# produce valid entries
# ---------------------------------------------------------------------------

# **Validates: Requirements 7.3**

@given(
    entries=st.lists(log_entry_data, min_size=2, max_size=30),
)
@settings(max_examples=100)
def test_concurrent_log_writes_produce_valid_entries(entries):
    """N threads writing concurrently produce N complete valid JSON lines."""
    with tempfile.NamedTemporaryFile(suffix=".log", delete=False) as tmp:
        log_path = tmp.name

    logger = ChangeLogger(log_path)
    n = len(entries)
    barrier = threading.Barrier(n)
    errors = []

    def _write(entry_data):
        try:
            barrier.wait(timeout=5)
            # Use log_change which internally calls _write_entry
            diff = {
                "has_changes": True,
                "context": entry_data["context"],
            }
            logger.log_change(diff, action_taken=entry_data["event_type"])
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_write, args=(e,)) for e in entries]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, f"Threads raised errors: {errors}"

    # Read the log file and verify every line is valid JSON
    with open(log_path, "r") as f:
        lines = [line for line in f.read().splitlines() if line.strip()]

    # Total number of lines must equal N
    assert len(lines) == n, f"Expected {n} lines, got {len(lines)}"

    # Every line must be a complete, parseable JSON object
    for i, line in enumerate(lines):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            pytest.fail(f"Line {i} is not valid JSON: {line!r}")

        # Each entry must have the expected top-level keys
        assert "timestamp" in obj, f"Line {i} missing 'timestamp'"
        assert "event_type" in obj, f"Line {i} missing 'event_type'"
        assert "details" in obj, f"Line {i} missing 'details'"
        assert "severity" in obj, f"Line {i} missing 'severity'"
