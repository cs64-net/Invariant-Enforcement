"""
Property-based tests for TaskQueue.

Tests Properties 1-6 from the backend-concurrency-scaling design document.
Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

import os
import json
import tempfile
from datetime import datetime, timezone

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.task_queue import (
    Task,
    TaskQueue,
    TaskStatus,
    TaskType,
    QueueFullError,
)

# ---------------------------------------------------------------------------
# Hypothesis strategies
# ---------------------------------------------------------------------------

task_types = st.sampled_from(list(TaskType))
task_statuses = st.sampled_from(list(TaskStatus))
firewall_ids = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N"), whitelist_characters="-_"),
    min_size=1,
    max_size=20,
)


def make_queue(max_size: int = 100) -> TaskQueue:
    """Create a TaskQueue backed by a unique temporary file."""
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    os.unlink(path)  # queue will create it on first persist
    return TaskQueue(persist_path=path, max_size=max_size)


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 1: Task persistence round-trip
# ---------------------------------------------------------------------------


class TestTaskPersistenceRoundTrip:
    """
    **Validates: Requirements 1.1, 3.6, 8.3, 8.4**

    For any set of tasks in any combination of statuses, persisting the queue
    to disk and reloading it should produce an equivalent set of tasks, with
    the exception that any IN_PROGRESS tasks are reset to PENDING.
    """

    @given(
        task_specs=st.lists(
            st.tuples(task_types, firewall_ids, task_statuses),
            min_size=0,
            max_size=20,
        )
    )
    @settings(max_examples=100)
    def test_persist_reload_round_trip(self, task_specs):
        # Feature: backend-concurrency-scaling, Property 1: Task persistence round-trip
        q = make_queue()

        # Submit tasks and move them to the requested statuses
        for task_type, fw_id, target_status in task_specs:
            task = q.submit(task_type, fw_id)

            if target_status == TaskStatus.IN_PROGRESS:
                q.update_task(task.id, TaskStatus.IN_PROGRESS)
            elif target_status == TaskStatus.COMPLETED:
                q.update_task(task.id, TaskStatus.IN_PROGRESS)
                q.update_task(task.id, TaskStatus.COMPLETED, result={"ok": True})
            elif target_status == TaskStatus.FAILED:
                q.update_task(task.id, TaskStatus.IN_PROGRESS)
                q.update_task(task.id, TaskStatus.FAILED, error="test error")

        # Snapshot before persist
        orig_list, _ = q.list_tasks()
        original_tasks = {t.id: t for t in orig_list}
        q.persist()

        # Reload into a fresh queue
        q2 = TaskQueue(persist_path=q._persist_path, max_size=100)
        q2.load()
        reload_list, _ = q2.list_tasks()
        reloaded_tasks = {t.id: t for t in reload_list}

        assert set(original_tasks.keys()) == set(reloaded_tasks.keys())

        for task_id, orig in original_tasks.items():
            reloaded = reloaded_tasks[task_id]
            assert reloaded.type == orig.type
            assert reloaded.firewall_id == orig.firewall_id

            if orig.status == TaskStatus.IN_PROGRESS:
                # IN_PROGRESS must be reset to PENDING on reload
                assert reloaded.status == TaskStatus.PENDING
                assert reloaded.started_at is None
            else:
                assert reloaded.status == orig.status


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 2: New task invariants
# ---------------------------------------------------------------------------


class TestNewTaskInvariants:
    """
    **Validates: Requirements 1.2, 1.3**

    For any task type and firewall ID, a submitted task has a unique non-empty
    ID, created_at not before submission, and status PENDING.
    """

    @given(
        submissions=st.lists(
            st.tuples(task_types, firewall_ids),
            min_size=1,
            max_size=30,
        )
    )
    @settings(max_examples=100)
    def test_submitted_task_invariants(self, submissions):
        # Feature: backend-concurrency-scaling, Property 2: New task invariants
        q = make_queue()

        before = datetime.now(timezone.utc)
        seen_ids: set = set()
        for task_type, fw_id in submissions:
            task = q.submit(task_type, fw_id)

            # (a) non-empty unique ID
            assert task.id
            assert task.id not in seen_ids
            seen_ids.add(task.id)

            # (b) created_at not before submission time
            assert task.created_at >= before

            # (c) status is PENDING
            assert task.status == TaskStatus.PENDING


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 3: FIFO ordering
# ---------------------------------------------------------------------------


class TestFIFOOrdering:
    """
    **Validates: Requirements 1.4, 1.5**

    For any sequence of N submitted tasks, dequeuing N tasks returns them in
    submission order.
    """

    @given(
        n=st.integers(min_value=1, max_value=30),
        task_type=task_types,
    )
    @settings(max_examples=100)
    def test_fifo_dequeue_order(self, n, task_type):
        # Feature: backend-concurrency-scaling, Property 3: FIFO ordering
        q = make_queue()

        submitted_ids = []
        for i in range(n):
            task = q.submit(task_type, f"fw-{i}")
            submitted_ids.append(task.id)

        dequeued_ids = []
        for _ in range(n):
            task = q.dequeue()
            assert task is not None
            dequeued_ids.append(task.id)

        assert dequeued_ids == submitted_ids

        # Queue should now be empty of pending tasks
        assert q.dequeue() is None


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 4: Queue capacity enforcement
# ---------------------------------------------------------------------------


class TestQueueCapacityEnforcement:
    """
    **Validates: Requirements 1.6**

    After max_size submissions, the next submission raises QueueFullError and
    the queue remains unchanged.
    """

    @given(
        max_size=st.integers(min_value=1, max_value=20),
        task_type=task_types,
        fw_id=firewall_ids,
    )
    @settings(max_examples=100)
    def test_queue_full_error(self, max_size, task_type, fw_id):
        # Feature: backend-concurrency-scaling, Property 4: Queue capacity enforcement
        q = make_queue(max_size=max_size)

        # Fill the queue to capacity
        for i in range(max_size):
            q.submit(task_type, f"fw-{i}")

        stats_before = q.get_stats()

        # Next submission must raise QueueFullError
        with pytest.raises(QueueFullError):
            q.submit(task_type, fw_id)

        # Queue unchanged
        stats_after = q.get_stats()
        assert stats_after["total"] == max_size
        assert stats_after == stats_before


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 5: Task completion state invariants
# ---------------------------------------------------------------------------


class TestTaskCompletionStateInvariants:
    """
    **Validates: Requirements 1.7**

    Completed/failed tasks have valid timestamps and error strings.
    """

    @given(
        task_type=task_types,
        fw_id=firewall_ids,
        should_fail=st.booleans(),
        error_msg=st.text(min_size=1, max_size=50),
    )
    @settings(max_examples=100)
    def test_completion_state_invariants(self, task_type, fw_id, should_fail, error_msg):
        # Feature: backend-concurrency-scaling, Property 5: Task completion state invariants
        q = make_queue()

        task = q.submit(task_type, fw_id)
        q.update_task(task.id, TaskStatus.IN_PROGRESS)

        if should_fail:
            q.update_task(task.id, TaskStatus.FAILED, error=error_msg)
        else:
            q.update_task(task.id, TaskStatus.COMPLETED, result={"ok": True})

        updated = q.get_task(task.id)
        assert updated is not None

        # (a) completed_at is not None and not before created_at
        assert updated.completed_at is not None
        assert updated.completed_at >= updated.created_at

        # (b) started_at is not None, not before created_at, not after completed_at
        assert updated.started_at is not None
        assert updated.started_at >= updated.created_at
        assert updated.started_at <= updated.completed_at

        # (c) if failed, error string is non-empty
        if should_fail:
            assert updated.status == TaskStatus.FAILED
            assert updated.error is not None
            assert len(updated.error) > 0
        else:
            assert updated.status == TaskStatus.COMPLETED


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 6: Task filtering accuracy
# ---------------------------------------------------------------------------


class TestTaskFilteringAccuracy:
    """
    **Validates: Requirements 1.8, 9.3**

    Filtering by status/firewall_id/task_type returns exactly matching tasks.
    """

    @given(
        task_specs=st.lists(
            st.tuples(task_types, firewall_ids),
            min_size=1,
            max_size=20,
        ),
        filter_status=st.one_of(st.none(), task_statuses),
        filter_fw_id=st.one_of(st.none(), firewall_ids),
        filter_type=st.one_of(st.none(), task_types),
    )
    @settings(max_examples=100)
    def test_filtering_accuracy(self, task_specs, filter_status, filter_fw_id, filter_type):
        # Feature: backend-concurrency-scaling, Property 6: Task filtering accuracy
        q = make_queue()

        all_tasks = []
        for task_type, fw_id in task_specs:
            task = q.submit(task_type, fw_id)
            all_tasks.append(task)

        # Move some tasks to different statuses for variety
        for i, task in enumerate(all_tasks):
            if i % 4 == 1:
                q.update_task(task.id, TaskStatus.IN_PROGRESS)
            elif i % 4 == 2:
                q.update_task(task.id, TaskStatus.IN_PROGRESS)
                q.update_task(task.id, TaskStatus.COMPLETED, result={"ok": True})
            elif i % 4 == 3:
                q.update_task(task.id, TaskStatus.IN_PROGRESS)
                q.update_task(task.id, TaskStatus.FAILED, error="err")

        # Refresh task objects to get current statuses
        current_tasks, _ = q.list_tasks()

        # Apply filter via the API
        filtered, _ = q.list_tasks(
            status=filter_status,
            firewall_id=filter_fw_id,
            task_type=filter_type,
        )

        # Compute expected set manually
        expected = current_tasks
        if filter_status is not None:
            expected = [t for t in expected if t.status == filter_status]
        if filter_fw_id is not None:
            expected = [t for t in expected if t.firewall_id == filter_fw_id]
        if filter_type is not None:
            expected = [t for t in expected if t.type == filter_type]

        assert set(t.id for t in filtered) == set(t.id for t in expected)
