"""
Property-based tests for TaskExecutor.

Tests Properties 7, 8, 12, 13, 15, 19 from the backend-concurrency-scaling
design document.
Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

import logging
import os
import threading
import time
import tempfile
from types import SimpleNamespace

import pytest
from hypothesis import given, settings, assume, HealthCheck
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.task_queue import (
    TaskQueue,
    TaskStatus,
    TaskType,
)
from dcm_pfsense_apt_manager.core.task_executor import TaskExecutor

# ---------------------------------------------------------------------------
# Hypothesis strategies
# ---------------------------------------------------------------------------

task_types = st.sampled_from(list(TaskType))
firewall_ids = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N"), whitelist_characters="-_"),
    min_size=1,
    max_size=12,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_queue(max_size=100):
    """Create a TaskQueue backed by a unique temporary file."""
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    os.unlink(path)  # queue will create it on first persist
    return TaskQueue(persist_path=path, max_size=max_size)


def _make_mock_engine(delay=0.05):
    """Return a mock engine object with all expected methods."""
    def _method():
        time.sleep(delay)
        return SimpleNamespace(success=True)

    return SimpleNamespace(
        perform_scan=_method,
        capture_baseline=_method,
        enforce_baseline=_method,
        start_monitoring=_method,
        stop_monitoring=_method,
    )


def _make_failing_engine(error_msg="boom"):
    """Return a mock engine whose methods always raise."""
    def _method():
        raise RuntimeError(error_msg)

    return SimpleNamespace(
        perform_scan=_method,
        capture_baseline=_method,
        enforce_baseline=_method,
        start_monitoring=_method,
        stop_monitoring=_method,
    )


def _make_selective_engine(fail_fw_ids, delay=0.05):
    """Return an engine_provider that fails for specific firewalls.

    Args:
        fail_fw_ids: set of firewall IDs that should raise.
        delay: sleep time for successful tasks.
    """
    def provider(fw_id):
        if fw_id in fail_fw_ids:
            return _make_failing_engine(f"failure for {fw_id}")
        return _make_mock_engine(delay=delay)
    return provider


def _wait_for_tasks(q, expected_done, timeout=15):
    """Block until at least *expected_done* tasks are completed or failed."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        stats = q.get_stats()
        done = stats.get("completed", 0) + stats.get("failed", 0)
        if done >= expected_done:
            return
        time.sleep(0.05)


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 7: Worker pool concurrency limit
# ---------------------------------------------------------------------------


class TestWorkerPoolConcurrencyLimit:
    """
    **Validates: Requirements 2.1**

    For any configured max_workers value, the number of tasks in in_progress
    status at any point in time should never exceed max_workers.
    """

    @given(
        max_workers=st.integers(min_value=1, max_value=4),
        n_tasks=st.integers(min_value=2, max_value=12),
    )
    @settings(max_examples=100, deadline=None)
    def test_in_progress_never_exceeds_max_workers(self, max_workers, n_tasks):
        # Feature: backend-concurrency-scaling, Property 7: Worker pool concurrency limit
        assume(n_tasks > max_workers)

        q = _make_queue()

        # Track peak concurrency with a threading counter
        current_count = 0
        peak_count = 0
        counter_lock = threading.Lock()

        def slow_method():
            nonlocal current_count, peak_count
            with counter_lock:
                current_count += 1
                if current_count > peak_count:
                    peak_count = current_count
            time.sleep(0.05)
            with counter_lock:
                current_count -= 1
            return SimpleNamespace(success=True)

        def engine_provider(fw_id):
            return SimpleNamespace(
                perform_scan=slow_method,
                capture_baseline=slow_method,
                enforce_baseline=slow_method,
                start_monitoring=slow_method,
                stop_monitoring=slow_method,
            )

        # Submit tasks across different firewalls to avoid dedup blocking
        for i in range(n_tasks):
            q.submit(TaskType.SCAN, f"fw-{i}")

        executor = TaskExecutor(
            task_queue=q,
            engine_provider=engine_provider,
            max_workers=max_workers,
            task_timeout=30,
        )
        executor.start()
        _wait_for_tasks(q, n_tasks)
        executor.shutdown(timeout=10)

        assert peak_count <= max_workers, (
            f"Peak concurrency {peak_count} exceeded max_workers {max_workers}"
        )


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 8: Per-firewall same-type deduplication
# ---------------------------------------------------------------------------


class TestPerFirewallSameTypeDeduplication:
    """
    **Validates: Requirements 2.3**

    At most one task of the same type per firewall should be in_progress at
    any point in time.
    """

    @given(
        task_type=task_types,
        n_duplicates=st.integers(min_value=2, max_value=4),
    )
    @settings(max_examples=100, deadline=None)
    def test_at_most_one_same_type_per_firewall_in_progress(
        self, task_type, n_duplicates
    ):
        # Feature: backend-concurrency-scaling, Property 8: Per-firewall same-type deduplication
        q = _make_queue()
        fw_id = "fw-dedup"

        # Track per-(firewall, type) concurrency
        concurrent_same = 0
        peak_same = 0
        same_lock = threading.Lock()

        def tracked_method():
            nonlocal concurrent_same, peak_same
            with same_lock:
                concurrent_same += 1
                if concurrent_same > peak_same:
                    peak_same = concurrent_same
            time.sleep(0.02)
            with same_lock:
                concurrent_same -= 1
            return SimpleNamespace(success=True)

        def engine_provider(fid):
            return SimpleNamespace(
                perform_scan=tracked_method,
                capture_baseline=tracked_method,
                enforce_baseline=tracked_method,
                start_monitoring=tracked_method,
                stop_monitoring=tracked_method,
            )

        # Submit multiple tasks of the same type for the same firewall
        for _ in range(n_duplicates):
            q.submit(task_type, fw_id)

        executor = TaskExecutor(
            task_queue=q,
            engine_provider=engine_provider,
            max_workers=4,
            task_timeout=30,
        )
        executor.start()
        _wait_for_tasks(q, n_duplicates, timeout=30)
        executor.shutdown(timeout=10)

        assert peak_same <= 1, (
            f"Peak concurrent same-type tasks for {fw_id} was {peak_same}, expected <= 1"
        )


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 12: Per-firewall fault isolation
# ---------------------------------------------------------------------------


class TestPerFirewallFaultIsolation:
    """
    **Validates: Requirements 5.2, 5.3, 2.6**

    If a task for one firewall fails, tasks for all other firewalls should
    continue to execute and complete successfully.
    """

    @given(
        n_good_firewalls=st.integers(min_value=1, max_value=4),
        n_bad_firewalls=st.integers(min_value=1, max_value=3),
    )
    @settings(max_examples=100, deadline=None)
    def test_failure_on_one_fw_does_not_affect_others(
        self, n_good_firewalls, n_bad_firewalls
    ):
        # Feature: backend-concurrency-scaling, Property 12: Per-firewall fault isolation
        q = _make_queue()

        good_fws = {f"good-{i}" for i in range(n_good_firewalls)}
        bad_fws = {f"bad-{i}" for i in range(n_bad_firewalls)}

        provider = _make_selective_engine(fail_fw_ids=bad_fws, delay=0.02)

        good_task_ids = []
        bad_task_ids = []

        for fw in sorted(good_fws):
            t = q.submit(TaskType.SCAN, fw)
            good_task_ids.append(t.id)
        for fw in sorted(bad_fws):
            t = q.submit(TaskType.SCAN, fw)
            bad_task_ids.append(t.id)

        total = len(good_task_ids) + len(bad_task_ids)

        executor = TaskExecutor(
            task_queue=q,
            engine_provider=provider,
            max_workers=4,
            task_timeout=30,
        )
        executor.start()
        _wait_for_tasks(q, total)
        executor.shutdown(timeout=10)

        # All good-firewall tasks must have completed successfully
        for tid in good_task_ids:
            task = q.get_task(tid)
            assert task is not None
            assert task.status == TaskStatus.COMPLETED, (
                f"Good-firewall task {tid} has status {task.status}, expected COMPLETED"
            )

        # All bad-firewall tasks must have failed
        for tid in bad_task_ids:
            task = q.get_task(tid)
            assert task is not None
            assert task.status == TaskStatus.FAILED, (
                f"Bad-firewall task {tid} has status {task.status}, expected FAILED"
            )


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 13: Per-firewall error count isolation
# ---------------------------------------------------------------------------


class TestPerFirewallErrorCountIsolation:
    """
    **Validates: Requirements 5.4**

    Error counts are independent per firewall. Incrementing the error count
    for one firewall should not change the error count for another.
    """

    @given(
        n_failures_a=st.integers(min_value=1, max_value=5),
        n_failures_b=st.integers(min_value=1, max_value=5),
    )
    @settings(max_examples=100, deadline=None)
    def test_error_counts_independent_per_firewall(
        self, n_failures_a, n_failures_b
    ):
        # Feature: backend-concurrency-scaling, Property 13: Per-firewall error count isolation
        q = _make_queue()

        fw_a = "fw-error-a"
        fw_b = "fw-error-b"
        fail_set = {fw_a, fw_b}

        provider = _make_selective_engine(fail_fw_ids=fail_set, delay=0.01)

        # Submit failing tasks for fw_a and fw_b
        # Use different task types to avoid dedup blocking
        types_list = list(TaskType)
        for i in range(n_failures_a):
            q.submit(types_list[i % len(types_list)], fw_a)
        for i in range(n_failures_b):
            q.submit(types_list[i % len(types_list)], fw_b)

        total = n_failures_a + n_failures_b

        executor = TaskExecutor(
            task_queue=q,
            engine_provider=provider,
            max_workers=4,
            task_timeout=30,
        )
        executor.start()
        _wait_for_tasks(q, total)
        executor.shutdown(timeout=10)

        # Error counts must be independent
        assert executor.get_error_count(fw_a) == n_failures_a, (
            f"fw_a error count {executor.get_error_count(fw_a)} != expected {n_failures_a}"
        )
        assert executor.get_error_count(fw_b) == n_failures_b, (
            f"fw_b error count {executor.get_error_count(fw_b)} != expected {n_failures_b}"
        )
        # A firewall with no failures should have 0
        assert executor.get_error_count("fw-never-seen") == 0


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 19: State transition logging
# ---------------------------------------------------------------------------


class TestStateTransitionLogging:
    """
    **Validates: Requirements 9.2**

    Each state transition produces a log entry containing the task ID,
    firewall ID, task type, status, and timestamp.
    """

    @given(
        task_type=task_types,
        fw_id=firewall_ids,
    )
    @settings(
        max_examples=100,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_state_transitions_produce_log_entries(
        self, task_type, fw_id, caplog
    ):
        # Feature: backend-concurrency-scaling, Property 19: State transition logging
        q = _make_queue()

        def engine_provider(fid):
            return _make_mock_engine(delay=0.01)

        task = q.submit(task_type, fw_id)

        executor = TaskExecutor(
            task_queue=q,
            engine_provider=engine_provider,
            max_workers=2,
            task_timeout=30,
        )

        with caplog.at_level(logging.INFO):
            caplog.clear()
            executor.start()
            _wait_for_tasks(q, 1, timeout=10)
            executor.shutdown(timeout=10)

        log_text = caplog.text

        # PENDING → IN_PROGRESS transition log
        assert task.id in log_text, f"Task ID {task.id} not found in logs"
        assert fw_id in log_text, f"Firewall ID {fw_id} not found in logs"
        assert task_type.value in log_text, f"Task type {task_type.value} not found in logs"

        # Check for the dispatched (PENDING→IN_PROGRESS) log entry
        assert "PENDING" in log_text and "IN_PROGRESS" in log_text, (
            "Missing PENDING→IN_PROGRESS transition in logs"
        )

        # Check for the completion log entry (IN_PROGRESS→COMPLETED or IN_PROGRESS→FAILED)
        assert "COMPLETED" in log_text or "FAILED" in log_text, (
            "Missing completion transition in logs"
        )

        # Verify timestamp is present (ISO format with T separator)
        assert "T" in log_text, "No timestamp found in log entries"


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 15: Concurrent queue operations preserve all tasks
# ---------------------------------------------------------------------------


class TestConcurrentQueueOperationsPreserveAllTasks:
    """
    **Validates: Requirements 7.2**

    N concurrent submissions produce exactly N tasks with no duplicates and
    no lost submissions.
    """

    @given(
        n_threads=st.integers(min_value=2, max_value=10),
        tasks_per_thread=st.integers(min_value=1, max_value=5),
    )
    @settings(max_examples=100, deadline=None)
    def test_concurrent_submissions_produce_exact_count(
        self, n_threads, tasks_per_thread
    ):
        # Feature: backend-concurrency-scaling, Property 15: Concurrent queue operations preserve all tasks
        total_expected = n_threads * tasks_per_thread
        q = _make_queue(max_size=max(total_expected + 10, 100))

        collected_ids = []
        ids_lock = threading.Lock()
        barrier = threading.Barrier(n_threads)
        errors = []

        def submitter(thread_idx):
            try:
                barrier.wait(timeout=5)
                for j in range(tasks_per_thread):
                    task = q.submit(TaskType.SCAN, f"fw-{thread_idx}-{j}")
                    with ids_lock:
                        collected_ids.append(task.id)
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=submitter, args=(i,))
            for i in range(n_threads)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert not errors, f"Submission errors: {errors}"

        # Exactly N tasks, no duplicates
        assert len(collected_ids) == total_expected, (
            f"Expected {total_expected} task IDs, got {len(collected_ids)}"
        )
        assert len(set(collected_ids)) == total_expected, (
            f"Duplicate task IDs found: {total_expected - len(set(collected_ids))} duplicates"
        )

        # Queue stats should match
        stats = q.get_stats()
        assert stats["total"] == total_expected, (
            f"Queue total {stats['total']} != expected {total_expected}"
        )
