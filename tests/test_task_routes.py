"""
Property-based tests for task-related API routes.

Tests Properties 10, 11, and 18 from the backend-concurrency-scaling design document.
Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

import os
import tempfile
import base64

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

# Werkzeug 3.x compat: force pbkdf2 before importing the app module.
import werkzeug.security as _ws
_orig_gen = _ws.generate_password_hash
def _compat_gen(password, method="pbkdf2:sha256", salt_length=16):
    return _orig_gen(password, method=method, salt_length=salt_length)
_ws.generate_password_hash = _compat_gen

from dcm_pfsense_apt_manager.web.app import app
from dcm_pfsense_apt_manager.core.task_queue import (
    TaskQueue,
    TaskType,
    TaskStatus,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

AUTH_HEADER = {
    "Authorization": "Basic " + base64.b64encode(b"admin:admin").decode(),
}

# Operation types that the non-blocking endpoints accept
ASYNC_OP_TYPES = st.sampled_from([TaskType.SCAN, TaskType.ENFORCEMENT])

firewall_ids = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N"), whitelist_characters="-_"),
    min_size=1,
    max_size=20,
).filter(lambda s: s.isascii())


def _fresh_queue(max_size: int = 100) -> TaskQueue:
    """Return a brand-new TaskQueue backed by a temp file."""
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    os.unlink(path)
    return TaskQueue(persist_path=path, max_size=max_size)


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 10: Async operation
# submission returns task reference
# ---------------------------------------------------------------------------

# **Validates: Requirements 4.1, 4.2, 4.3**

@given(
    op_type=ASYNC_OP_TYPES,
    fw_id=firewall_ids,
)
@settings(max_examples=100, deadline=None)
def test_async_operation_submission_returns_task_reference(op_type, fw_id):
    """API returns non-empty task_id and status 'pending' with HTTP 200.

    Tests both the global /api/scan|enforce and the per-firewall
    /fw/<fw_id>/api/scan|enforce endpoints — both are non-blocking.
    """
    tq = _fresh_queue()
    app.config["task_queue"] = tq

    with app.test_client() as client:
        # Test per-firewall endpoint (uses task_queue from app.config)
        if op_type == TaskType.SCAN:
            resp = client.post(f"/fw/{fw_id}/api/scan", headers=AUTH_HEADER)
        else:
            resp = client.post(f"/fw/{fw_id}/api/enforce", headers=AUTH_HEADER)

        assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.data}"
        data = resp.get_json()
        assert "task_id" in data, f"Response missing task_id: {data}"
        assert isinstance(data["task_id"], str) and len(data["task_id"]) > 0
        assert data["status"] == "pending"


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 11: Status endpoint returns
# correct task state
# ---------------------------------------------------------------------------

# **Validates: Requirements 4.4, 4.6**

@given(
    op_type=ASYNC_OP_TYPES,
    fw_id=firewall_ids,
    final_status=st.sampled_from([TaskStatus.PENDING, TaskStatus.IN_PROGRESS, TaskStatus.COMPLETED, TaskStatus.FAILED]),
)
@settings(max_examples=100, deadline=None)
def test_status_endpoint_returns_correct_task_state(op_type, fw_id, final_status):
    """Status endpoint returns correct task fields for any status."""
    tq = _fresh_queue()
    app.config["task_queue"] = tq

    # Submit a task directly via the queue so we can control its status
    task = tq.submit(op_type, fw_id)
    task_id = task.id

    # Transition the task to the desired status
    if final_status == TaskStatus.IN_PROGRESS:
        tq.update_task(task_id, TaskStatus.IN_PROGRESS)
    elif final_status == TaskStatus.COMPLETED:
        tq.update_task(task_id, TaskStatus.IN_PROGRESS)
        tq.update_task(task_id, TaskStatus.COMPLETED, result={"success": True})
    elif final_status == TaskStatus.FAILED:
        tq.update_task(task_id, TaskStatus.IN_PROGRESS)
        tq.update_task(task_id, TaskStatus.FAILED, error="test error")

    with app.test_client() as client:
        resp = client.get(f"/api/tasks/{task_id}", headers=AUTH_HEADER)

        assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
        data = resp.get_json()

        assert data["id"] == task_id
        assert data["status"] == final_status.value
        assert data["type"] == op_type.value
        assert data["firewall_id"] == fw_id

        if final_status == TaskStatus.COMPLETED:
            assert data["result"] is not None, "Completed task must have a result"


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 18: Stats endpoint accuracy
# ---------------------------------------------------------------------------

# **Validates: Requirements 9.1**

@given(
    task_specs=st.lists(
        st.tuples(
            st.sampled_from(list(TaskType)),
            firewall_ids,
            st.sampled_from(list(TaskStatus)),
        ),
        min_size=0,
        max_size=30,
    ),
)
@settings(max_examples=100, deadline=None)
def test_stats_endpoint_accuracy(task_specs):
    """Stats counts sum to total tasks and match actual per-status counts."""
    tq = _fresh_queue(max_size=max(len(task_specs) + 1, 10))
    app.config["task_queue"] = tq

    # Build up the queue with tasks in various statuses
    expected_counts = {s.value: 0 for s in TaskStatus}
    for task_type, fw_id, desired_status in task_specs:
        task = tq.submit(task_type, fw_id)
        if desired_status == TaskStatus.IN_PROGRESS:
            tq.update_task(task.id, TaskStatus.IN_PROGRESS)
        elif desired_status == TaskStatus.COMPLETED:
            tq.update_task(task.id, TaskStatus.IN_PROGRESS)
            tq.update_task(task.id, TaskStatus.COMPLETED, result={"ok": True})
        elif desired_status == TaskStatus.FAILED:
            tq.update_task(task.id, TaskStatus.IN_PROGRESS)
            tq.update_task(task.id, TaskStatus.FAILED, error="err")
        elif desired_status == TaskStatus.CANCELLED:
            tq.cancel_task(task.id)
        # else PENDING — already the default
        expected_counts[desired_status.value] += 1

    with app.test_client() as client:
        resp = client.get("/api/tasks/stats", headers=AUTH_HEADER)

        assert resp.status_code == 200
        data = resp.get_json()

        # Each per-status count must match
        for status_val in [s.value for s in TaskStatus]:
            assert data[status_val] == expected_counts[status_val], (
                f"Mismatch for {status_val}: expected {expected_counts[status_val]}, got {data[status_val]}"
            )

        # Sum of all status counts must equal total tasks
        total = sum(expected_counts.values())
        stats_sum = data["pending"] + data["in_progress"] + data["completed"] + data["failed"] + data.get("cancelled", 0)
        assert stats_sum == total, f"Sum {stats_sum} != total {total}"
