"""
Property-based tests for LogAggregator using Hypothesis.

Shared generators and fixtures are defined here for reuse across
all property tests (Properties 1-7) for the central-activity-log feature.
"""

import json
import os
import tempfile

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.firewall_registry import FirewallRegistry
from dcm_pfsense_apt_manager.core.log_aggregator import LogAggregator

# ---------------------------------------------------------------------------
# Strategies (shared generators for all property tests)
# ---------------------------------------------------------------------------

EVENT_TYPES = ["change_detected", "enforcement", "error", "baseline_update"]
SEVERITIES = ["info", "warning", "critical"]


def st_firewall_id():
    """Generate a short unique firewall ID (alphanumeric, 4-8 chars)."""
    return st.text(
        alphabet="abcdefghijklmnopqrstuvwxyz0123456789",
        min_size=4,
        max_size=8,
    )


def st_firewall_name():
    """Generate a human-readable firewall display name."""
    return st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_",
        min_size=1,
        max_size=30,
    ).filter(lambda s: s.strip())


def st_timestamp():
    """Generate an ISO 8601 timestamp string."""
    return st.datetimes(
        min_value=__import__("datetime").datetime(2020, 1, 1),
        max_value=__import__("datetime").datetime(2025, 12, 31),
    ).map(lambda dt: dt.isoformat())


def st_log_entry():
    """Generate a single valid NDJSON log entry dict."""
    return st.fixed_dictionaries({
        "timestamp": st_timestamp(),
        "event_type": st.sampled_from(EVENT_TYPES),
        "severity": st.sampled_from(SEVERITIES),
        "details": st.fixed_dictionaries({
            "message": st.text(min_size=0, max_size=50),
        }),
    })


def st_log_entries(min_size=0, max_size=10):
    """Generate a list of valid log entry dicts."""
    return st.lists(st_log_entry(), min_size=min_size, max_size=max_size)


def st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10):
    """
    Generate a dict mapping firewall specs to their log entries.

    Returns: st.SearchStrategy[list[tuple[str, str, str, list[dict]]]]
        Each tuple is (fw_id, fw_name, fw_host, log_entries).
    """
    return st.lists(
        st.tuples(
            st_firewall_id(),
            st_firewall_name(),
            st.just("https://10.0.0.1"),
            st_log_entries(min_size=0, max_size=max_entries),
        ),
        min_size=min_firewalls,
        max_size=max_firewalls,
    ).filter(lambda fws: len({fw[0] for fw in fws}) == len(fws))  # unique IDs


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def setup_temp_registry(tmp_dir, firewalls):
    """
    Create a FirewallRegistry in tmp_dir with the given firewalls and their
    NDJSON log files.

    Args:
        tmp_dir: Path to temporary data directory.
        firewalls: list of (fw_id, fw_name, fw_host, log_entries) tuples.

    Returns:
        FirewallRegistry instance.
    """
    registry = FirewallRegistry(tmp_dir)

    for fw_id, fw_name, fw_host, log_entries in firewalls:
        # Register the firewall via the registry's JSON file
        # We write directly to avoid uuid generation
        fw_dir = os.path.join(tmp_dir, "firewalls", fw_id)
        os.makedirs(fw_dir, exist_ok=True)

        # Write NDJSON log file
        log_path = os.path.join(fw_dir, "changes.log")
        with open(log_path, "w") as f:
            for entry in log_entries:
                f.write(json.dumps(entry) + "\n")

    # Write the registry JSON directly so IDs match what we generated
    import datetime

    registry_data = []
    for fw_id, fw_name, fw_host, _ in firewalls:
        registry_data.append({
            "id": fw_id,
            "name": fw_name,
            "host": fw_host,
            "added_at": datetime.datetime.utcnow().isoformat(),
            "last_seen": None,
            "notes": "",
        })

    registry_file = os.path.join(tmp_dir, "firewalls.json")
    with open(registry_file, "w") as f:
        json.dump(registry_data, f)

    return registry


# ---------------------------------------------------------------------------
# Feature: central-activity-log, Property 1: Aggregation completeness
# ---------------------------------------------------------------------------
# **Validates: Requirements 1.2, 2.1**


@given(firewalls=st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10))
@settings(max_examples=100)
def test_aggregation_completeness(firewalls):
    """
    Property 1: Aggregation completeness

    For any set of registered firewalls with NDJSON log files, the set of
    distinct firewall_id values returned by get_logs() (no filters, large
    per_page) must equal the set of firewall IDs that have non-empty
    parseable log files.

    **Validates: Requirements 1.2, 2.1**
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        registry = setup_temp_registry(tmp_dir, firewalls)
        aggregator = LogAggregator(registry)

        # Compute total entries to set per_page large enough
        total_entries = sum(len(entries) for _, _, _, entries in firewalls)
        per_page = max(total_entries + 1, 1)

        result = aggregator.get_logs(per_page=per_page)

        # Expected: firewall IDs that have at least one parseable log entry
        expected_fw_ids = {
            fw_id
            for fw_id, _, _, entries in firewalls
            if len(entries) > 0
        }

        # Actual: distinct firewall_id values in the result
        actual_fw_ids = {entry["firewall_id"] for entry in result["entries"]}

        assert actual_fw_ids == expected_fw_ids, (
            f"Expected firewall IDs {expected_fw_ids}, got {actual_fw_ids}"
        )


# ---------------------------------------------------------------------------
# Feature: central-activity-log, Property 2: Firewall context enrichment
# ---------------------------------------------------------------------------
# **Validates: Requirements 2.2**


@given(firewalls=st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10))
@settings(max_examples=100)
def test_firewall_context_enrichment(firewalls):
    """
    Property 2: Firewall context enrichment

    For each entry returned by get_logs(), assert firewall_id matches a
    registered firewall's ID and firewall_name matches that firewall's
    display name.

    **Validates: Requirements 2.2**
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        registry = setup_temp_registry(tmp_dir, firewalls)
        aggregator = LogAggregator(registry)

        # Build a lookup of expected fw_id -> fw_name
        expected_names = {fw_id: fw_name for fw_id, fw_name, _, _ in firewalls}

        # Fetch all entries (per_page large enough)
        total_entries = sum(len(entries) for _, _, _, entries in firewalls)
        per_page = max(total_entries + 1, 1)

        result = aggregator.get_logs(per_page=per_page)

        for entry in result["entries"]:
            fw_id = entry.get("firewall_id")
            fw_name = entry.get("firewall_name")

            # firewall_id must be one of the registered IDs
            assert fw_id in expected_names, (
                f"Entry has firewall_id={fw_id!r} which is not a registered firewall. "
                f"Registered IDs: {set(expected_names.keys())}"
            )

            # firewall_name must match the registered display name
            assert fw_name == expected_names[fw_id], (
                f"Entry firewall_name={fw_name!r} does not match registered name "
                f"{expected_names[fw_id]!r} for firewall_id={fw_id!r}"
            )


# ---------------------------------------------------------------------------
# Feature: central-activity-log, Property 3: Timestamp descending sort order
# ---------------------------------------------------------------------------
# **Validates: Requirements 2.3**


@given(firewalls=st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10))
@settings(max_examples=100)
def test_timestamp_descending_sort(firewalls):
    """
    Property 3: Timestamp descending sort order

    For every consecutive pair (entries[i], entries[i+1]) in the result,
    assert entries[i]["timestamp"] >= entries[i+1]["timestamp"].

    **Validates: Requirements 2.3**
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        registry = setup_temp_registry(tmp_dir, firewalls)
        aggregator = LogAggregator(registry)

        # Fetch all entries (per_page large enough to avoid pagination)
        total_entries = sum(len(entries) for _, _, _, entries in firewalls)
        per_page = max(total_entries + 1, 1)

        result = aggregator.get_logs(per_page=per_page)
        entries = result["entries"]

        for i in range(len(entries) - 1):
            ts_current = entries[i]["timestamp"]
            ts_next = entries[i + 1]["timestamp"]
            assert ts_current >= ts_next, (
                f"Entries not sorted descending by timestamp: "
                f"entries[{i}] has timestamp {ts_current!r} but "
                f"entries[{i+1}] has timestamp {ts_next!r}"
            )


# ---------------------------------------------------------------------------
# Feature: central-activity-log, Property 4: Filter correctness
# ---------------------------------------------------------------------------
# **Validates: Requirements 3.2, 4.2, 4.3, 5.2**


@given(
    firewalls=st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10),
    filter_event_type=st.one_of(st.none(), st.sampled_from(EVENT_TYPES)),
    filter_severity=st.one_of(st.none(), st.sampled_from(SEVERITIES)),
    use_firewall_filter=st.booleans(),
)
@settings(max_examples=100)
def test_filter_correctness(firewalls, filter_event_type, filter_severity, use_firewall_filter):
    """
    Property 4: Filter correctness

    Generate random filter combinations (firewall_id, event_type, severity —
    each optional). Assert every entry in the result matches all active filters.

    **Validates: Requirements 3.2, 4.2, 4.3, 5.2**
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        registry = setup_temp_registry(tmp_dir, firewalls)
        aggregator = LogAggregator(registry)

        # Pick a firewall_id filter from the generated set, or None
        if use_firewall_filter:
            filter_firewall_id = firewalls[0][0]  # pick first firewall's ID
        else:
            filter_firewall_id = None

        # Fetch all entries with per_page large enough to avoid pagination
        total_entries = sum(len(entries) for _, _, _, entries in firewalls)
        per_page = max(total_entries + 1, 1)

        result = aggregator.get_logs(
            firewall_id=filter_firewall_id,
            event_type=filter_event_type,
            severity=filter_severity,
            per_page=per_page,
        )

        for entry in result["entries"]:
            # If firewall_id filter is active, every entry must match
            if filter_firewall_id is not None:
                assert entry["firewall_id"] == filter_firewall_id, (
                    f"Entry firewall_id={entry['firewall_id']!r} does not match "
                    f"filter firewall_id={filter_firewall_id!r}"
                )

            # If event_type filter is active, every entry must match
            if filter_event_type is not None:
                assert entry["event_type"] == filter_event_type, (
                    f"Entry event_type={entry['event_type']!r} does not match "
                    f"filter event_type={filter_event_type!r}"
                )

            # If severity filter is active, every entry must match
            if filter_severity is not None:
                assert entry["severity"] == filter_severity, (
                    f"Entry severity={entry['severity']!r} does not match "
                    f"filter severity={filter_severity!r}"
                )


# ---------------------------------------------------------------------------
# Feature: central-activity-log, Property 5: Text search correctness
# ---------------------------------------------------------------------------
# **Validates: Requirements 6.2, 6.3**


@given(
    firewalls=st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10),
    search=st.one_of(st.none(), st.just(""), st.text(min_size=1, max_size=10)),
)
@settings(max_examples=100)
def test_text_search_correctness(firewalls, search):
    """
    Property 5: Text search correctness

    Generate random search strings (including empty/None). Assert every
    returned entry's JSON-serialized details field contains the search
    string as a case-insensitive substring. When search is empty or None,
    all entries pass (no filtering applied).

    **Validates: Requirements 6.2, 6.3**
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        registry = setup_temp_registry(tmp_dir, firewalls)
        aggregator = LogAggregator(registry)

        # Fetch all entries with per_page large enough to avoid pagination
        total_entries = sum(len(entries) for _, _, _, entries in firewalls)
        per_page = max(total_entries + 1, 1)

        result = aggregator.get_logs(search=search, per_page=per_page)

        if not search:
            # When search is empty or None, no text filtering is applied.
            # All parseable entries should be returned.
            assert result["total"] == total_entries, (
                f"Expected {total_entries} entries with empty/None search, "
                f"got {result['total']}"
            )
        else:
            # Every returned entry's JSON-serialized details must contain
            # the search string as a case-insensitive substring.
            for entry in result["entries"]:
                details_str = json.dumps(entry.get("details", {}))
                assert search.lower() in details_str.lower(), (
                    f"Entry details {details_str!r} does not contain "
                    f"search string {search!r} (case-insensitive)"
                )


# ---------------------------------------------------------------------------
# Feature: central-activity-log, Property 6: Pagination metadata consistency
# ---------------------------------------------------------------------------
# **Validates: Requirements 7.2**


@given(
    firewalls=st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10),
    page=st.integers(min_value=1, max_value=10),
    per_page=st.integers(min_value=1, max_value=50),
)
@settings(max_examples=100)
def test_pagination_metadata_consistency(firewalls, page, per_page):
    """
    Property 6: Pagination metadata consistency

    Generate random total counts and page/per_page values. Assert
    pages == ceil(total / per_page), count == len(entries),
    count <= per_page, and total equals the full unfiltered+filtered count.

    **Validates: Requirements 7.2**
    """
    import math

    with tempfile.TemporaryDirectory() as tmp_dir:
        registry = setup_temp_registry(tmp_dir, firewalls)
        aggregator = LogAggregator(registry)

        result = aggregator.get_logs(page=page, per_page=per_page)

        total = result["total"]
        pages = result["pages"]
        count = result["count"]
        entries = result["entries"]
        result_page = result["page"]
        result_per_page = result["per_page"]

        # pages == ceil(total / per_page), or 0 when total is 0
        if total == 0:
            expected_pages = 0
        else:
            expected_pages = math.ceil(total / result_per_page)
        assert pages == expected_pages, (
            f"Expected pages={expected_pages} (total={total}, per_page={result_per_page}), "
            f"got pages={pages}"
        )

        # count == len(entries)
        assert count == len(entries), (
            f"count={count} does not match len(entries)={len(entries)}"
        )

        # count <= per_page
        assert count <= result_per_page, (
            f"count={count} exceeds per_page={result_per_page}"
        )

        # page is within valid range
        if total > 0:
            assert 1 <= result_page <= pages, (
                f"page={result_page} is out of range [1, {pages}]"
            )
        else:
            assert result_page == 1, (
                f"Expected page=1 when total=0, got page={result_page}"
            )

        # total equals the full count of all entries (no pagination)
        total_entries = sum(len(e) for _, _, _, e in firewalls)
        assert total == total_entries, (
            f"total={total} does not match actual entry count={total_entries}"
        )


# ---------------------------------------------------------------------------
# Feature: central-activity-log, Property 7: Stats counts accuracy
# ---------------------------------------------------------------------------
# **Validates: Requirements 10.2**


@given(firewalls=st_firewalls_with_logs(min_firewalls=1, max_firewalls=5, max_entries=10))
@settings(max_examples=100)
def test_stats_counts_accuracy(firewalls):
    """
    Property 7: Stats counts accuracy

    For any set of registered firewalls with log entries, the stats endpoint
    must return counts per event_type that equal the actual number of
    parseable log entries of each type across all firewalls. The total field
    must equal the sum of all event_type counts.

    **Validates: Requirements 10.2**
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        registry = setup_temp_registry(tmp_dir, firewalls)
        aggregator = LogAggregator(registry)

        stats = aggregator.get_stats()

        # Compute expected counts from the generated data
        expected_counts = {
            "change_detected": 0,
            "enforcement": 0,
            "error": 0,
            "baseline_update": 0,
        }
        for _, _, _, log_entries in firewalls:
            for entry in log_entries:
                et = entry.get("event_type")
                if et in expected_counts:
                    expected_counts[et] += 1

        # Assert each event_type count matches
        for et in expected_counts:
            assert stats[et] == expected_counts[et], (
                f"Stats count for {et!r}: expected {expected_counts[et]}, "
                f"got {stats[et]}"
            )

        # Assert total equals the sum of all event_type counts
        expected_total = sum(expected_counts.values())
        assert stats["total"] == expected_total, (
            f"Stats total: expected {expected_total}, got {stats['total']}"
        )
