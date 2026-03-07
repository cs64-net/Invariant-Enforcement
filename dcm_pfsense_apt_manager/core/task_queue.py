"""
Task Queue for DCM pfSense APT Manager.

Provides a persistent, thread-safe task queue for managing firewall operations
(scans, baseline captures, enforcement, monitoring start/stop). Tasks are
persisted to disk as JSON so pending work survives application restarts.
"""

import json
import uuid
import threading
import collections
import logging
from datetime import datetime, timezone
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class TaskType(str, Enum):
    """Types of firewall operations that can be queued."""
    SCAN = "scan"
    BASELINE_CAPTURE = "baseline_capture"
    ENFORCEMENT = "enforcement"
    MONITORING_START = "monitoring_start"
    MONITORING_STOP = "monitoring_stop"
    HEALTH_CHECK = "health_check"


class TaskStatus(str, Enum):
    """Lifecycle states of a queued task."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class QueueFullError(Exception):
    """Raised when the task queue has reached its configured maximum size."""
    pass



@dataclass
class Task:
    """A unit of work representing a single firewall operation."""
    id: str
    type: TaskType
    firewall_id: str
    status: TaskStatus
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result: Optional[Dict[str, Any]] = field(default=None)
    error: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = field(default=None)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the task to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "type": self.type.value,
            "firewall_id": self.firewall_id,
            "status": self.status.value,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "result": self.result,
            "error": self.error,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Task":
        """Deserialize a task from a dictionary."""
        return cls(
            id=data["id"],
            type=TaskType(data["type"]),
            firewall_id=data["firewall_id"],
            status=TaskStatus(data["status"]),
            created_at=datetime.fromisoformat(data["created_at"]) if data.get("created_at") else None,
            started_at=datetime.fromisoformat(data["started_at"]) if data.get("started_at") else None,
            completed_at=datetime.fromisoformat(data["completed_at"]) if data.get("completed_at") else None,
            result=data.get("result"),
            error=data.get("error"),
            metadata=data.get("metadata"),
        )



class TaskQueue:
    """
    Thread-safe, persistent task queue.

    Backed by a ``collections.deque`` for FIFO ordering and a ``dict`` for
    O(1) lookup by task ID.  All public methods acquire an internal lock so
    the queue is safe to use from multiple threads.
    """

    def __init__(self, persist_path: str, max_size: int = 100) -> None:
        """
        Args:
            persist_path: Filesystem path for the JSON persistence file.
            max_size: Maximum number of tasks allowed in the queue.
        """
        self._persist_path = Path(persist_path)
        self._max_size = max_size
        self.max_history = 3000  # configurable via settings
        self._lock = threading.Lock()
        self._queue: collections.deque[str] = collections.deque()  # task IDs in FIFO order
        self._tasks: Dict[str, Task] = {}  # task ID -> Task for O(1) lookup

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def submit(self, task_type: TaskType, firewall_id: str, metadata: Optional[Dict[str, Any]] = None) -> Task:
        """Create and enqueue a new task.

        Raises:
            QueueFullError: If the queue has reached *max_size*.
        """
        with self._lock:
            # Clean up tasks stuck in IN_PROGRESS (e.g. after laptop sleep)
            self._reap_stale_tasks()

            active_count = sum(
                1 for t in self._tasks.values()
                if t.status in (TaskStatus.PENDING, TaskStatus.IN_PROGRESS)
            )
            if active_count >= self._max_size:
                raise QueueFullError(
                    f"Queue is full ({active_count} active tasks, limit {self._max_size}). Cannot accept new submissions."
                )

            task = Task(
                id=str(uuid.uuid4()),
                type=task_type,
                firewall_id=firewall_id,
                status=TaskStatus.PENDING,
                created_at=datetime.now(timezone.utc),
                metadata=metadata,
            )
            self._tasks[task.id] = task
            self._queue.append(task.id)
            self._persist_unlocked()
            logger.info(
                "Task submitted: id=%s type=%s firewall=%s status=%s",
                task.id, task.type.value, task.firewall_id, task.status.value,
            )
            return task

    def dequeue(self) -> Optional[Task]:
        """Remove and return the next PENDING task (FIFO).

        Returns ``None`` when no pending tasks are available.
        """
        with self._lock:
            for task_id in self._queue:
                task = self._tasks.get(task_id)
                if task and task.status == TaskStatus.PENDING:
                    self._queue.remove(task_id)
                    return task
            return None

    def requeue(self, task_id: str) -> None:
        """Re-add a task to the back of the FIFO queue and set status to PENDING.

        Used by the executor when a dequeued task cannot run yet (e.g. due to
        per-firewall deduplication) and must be retried later.
        """
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                logger.warning("requeue called for unknown task_id=%s", task_id)
                return
            task.status = TaskStatus.PENDING
            if task_id not in self._queue:
                self._queue.append(task_id)
            self._persist_unlocked()

    def update_task(
        self,
        task_id: str,
        status: TaskStatus,
        result: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ) -> None:
        """Update a task's status and optionally set result/error."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                logger.warning("update_task called for unknown task_id=%s", task_id)
                return

            old_status = task.status
            task.status = status

            if status == TaskStatus.IN_PROGRESS and task.started_at is None:
                task.started_at = datetime.now(timezone.utc)

            if status in (TaskStatus.COMPLETED, TaskStatus.FAILED):
                task.completed_at = datetime.now(timezone.utc)

            if result is not None:
                task.result = result
            if error is not None:
                task.error = error

            self._persist_unlocked()
            logger.info(
                "Task updated: id=%s firewall=%s type=%s %s->%s",
                task_id, task.firewall_id, task.type.value,
                old_status.value, status.value,
            )

    def record_completed(
        self,
        task_type: TaskType,
        firewall_id: str,
        success: bool,
        result: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
        started_at: Optional[datetime] = None,
    ) -> Task:
        """Insert a task that is already COMPLETED or FAILED.

        Used to log operations that ran outside the executor (e.g. automatic
        scans from the monitoring loop, SSE enforcement).  The task is never
        added to the FIFO queue, so the executor will never try to run it.

        If *started_at* is provided it is used for ``created_at`` and
        ``started_at`` so the task duration reflects the real wall-clock
        time the operation took.
        """
        now = datetime.now(timezone.utc)
        real_start = started_at if started_at is not None else now
        status = TaskStatus.COMPLETED if success else TaskStatus.FAILED
        with self._lock:
            task = Task(
                id=str(uuid.uuid4()),
                type=task_type,
                firewall_id=firewall_id,
                status=status,
                created_at=real_start,
                started_at=real_start,
                completed_at=now,
                result=result,
                error=error,
            )
            self._tasks[task.id] = task
            # NOT added to self._queue — executor will never see it
            self._persist_unlocked()
            logger.info(
                "Task recorded: id=%s type=%s firewall=%s status=%s",
                task.id, task.type.value, task.firewall_id, status.value,
            )
            return task

    def record_in_progress(
        self,
        task_type: TaskType,
        firewall_id: str,
    ) -> Task:
        """Insert a task as IN_PROGRESS for operations running outside the executor.

        Returns the task so the caller can later call ``update_task`` to
        transition it to COMPLETED or FAILED once the operation finishes.
        The task is never added to the FIFO queue.
        """
        now = datetime.now(timezone.utc)
        with self._lock:
            task = Task(
                id=str(uuid.uuid4()),
                type=task_type,
                firewall_id=firewall_id,
                status=TaskStatus.IN_PROGRESS,
                created_at=now,
                started_at=now,
            )
            self._tasks[task.id] = task
            self._persist_unlocked()
            logger.info(
                "Task in-progress: id=%s type=%s firewall=%s",
                task.id, task.type.value, task.firewall_id,
            )
            return task

    def cancel_task(self, task_id: str) -> bool:
        """Cancel a PENDING or IN_PROGRESS task.

        Returns ``True`` if the task was successfully cancelled, ``False``
        otherwise.
        """
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False
            if task.status not in (TaskStatus.PENDING, TaskStatus.IN_PROGRESS):
                return False
            task.status = TaskStatus.CANCELLED
            task.completed_at = datetime.now(timezone.utc)
            task.error = "Cancelled by user"
            # Remove from FIFO queue if present
            try:
                self._queue.remove(task_id)
            except ValueError:
                pass
            self._persist_unlocked()
            logger.info("Task cancelled: id=%s firewall=%s type=%s", task_id, task.firewall_id, task.type.value)
            return True

    def clear_all(self) -> int:
        """Remove all tasks from the queue and persistence file.

        Returns the number of tasks that were removed.
        """
        with self._lock:
            count = len(self._tasks)
            self._tasks.clear()
            self._queue.clear()
            self._persist_unlocked()
            logger.info("Cleared all %d tasks from queue", count)
            return count

    def clear_by_type(self, task_type: TaskType) -> int:
        """Remove all tasks of a given type from the queue.

        Returns the number of tasks that were removed.
        """
        with self._lock:
            to_remove = [
                tid for tid, t in self._tasks.items()
                if t.type == task_type
            ]
            for tid in to_remove:
                del self._tasks[tid]
                try:
                    self._queue.remove(tid)
                except ValueError:
                    pass
            if to_remove:
                self._persist_unlocked()
            logger.info("Cleared %d %s tasks from queue", len(to_remove), task_type.value)
            return len(to_remove)

    def get_task(self, task_id: str) -> Optional[Task]:
        """Retrieve a task by ID."""
        with self._lock:
            return self._tasks.get(task_id)

    def list_tasks(
        self,
        status: Optional[TaskStatus] = None,
        firewall_id: Optional[str] = None,
        task_type: Optional[TaskType] = None,
        page: int = 1,
        per_page: int = 50,
    ) -> tuple:
        """List tasks with optional filters and pagination.

        Returns ``(tasks, total)`` where *total* is the count before
        pagination so the caller can compute page counts.
        """
        with self._lock:
            filtered: List[Task] = []
            for task in self._tasks.values():
                if status is not None and task.status != status:
                    continue
                if firewall_id is not None and task.firewall_id != firewall_id:
                    continue
                if task_type is not None and task.type != task_type:
                    continue
                filtered.append(task)
            total = len(filtered)
            # Sort newest first
            filtered.sort(key=lambda t: t.created_at or datetime.min, reverse=True)
            start = (page - 1) * per_page
            return filtered[start:start + per_page], total

    def get_stats(self) -> Dict[str, int]:
        """Return counts by status plus total queue depth."""
        with self._lock:
            stats: Dict[str, int] = {s.value: 0 for s in TaskStatus}
            for task in self._tasks.values():
                stats[task.status.value] += 1
            stats["total"] = len(self._tasks)
            return stats

    def persist(self) -> None:
        """Write all tasks to the JSON persistence file (public, locked)."""
        with self._lock:
            self._persist_unlocked()

    def load(self) -> None:
        """Load tasks from the JSON persistence file.

        Any tasks that were ``IN_PROGRESS`` are reset to ``PENDING`` because
        the worker that was executing them no longer exists after a restart.
        """
        with self._lock:
            if not self._persist_path.exists():
                logger.info("No persisted queue file at %s", self._persist_path)
                return

            try:
                with open(self._persist_path, "r") as f:
                    data = json.load(f)
            except (json.JSONDecodeError, OSError) as exc:
                logger.error("Failed to load queue file: %s", exc)
                return

            self._tasks.clear()
            self._queue.clear()

            for task_data in data.get("tasks", []):
                task = Task.from_dict(task_data)
                if task.status == TaskStatus.IN_PROGRESS:
                    task.status = TaskStatus.PENDING
                    task.started_at = None
                self._tasks[task.id] = task
                if task.status == TaskStatus.PENDING:
                    self._queue.append(task.id)

            logger.info(
                "Loaded %d tasks from %s (%d pending)",
                len(self._tasks), self._persist_path,
                sum(1 for t in self._tasks.values() if t.status == TaskStatus.PENDING),
            )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _persist_unlocked(self) -> None:
        """Write tasks to disk.  Caller must already hold ``_lock``.

        Automatically trims completed/failed/cancelled tasks when the total
        exceeds 3000, keeping the newest entries.
        """
        # Auto-trim: keep at most max_history tasks
        max_history = self.max_history
        if len(self._tasks) > max_history:
            # Sort finished tasks oldest-first, remove the oldest
            terminal = {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED}
            finished = sorted(
                (t for t in self._tasks.values() if t.status in terminal),
                key=lambda t: t.completed_at or t.created_at or datetime.min,
            )
            to_remove = len(self._tasks) - max_history
            for task in finished[:to_remove]:
                del self._tasks[task.id]
            logger.info("Auto-trimmed %d old tasks (total was %d)", min(to_remove, len(finished)), len(self._tasks) + min(to_remove, len(finished)))

        self._persist_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"tasks": [t.to_dict() for t in self._tasks.values()]}

        def _json_default(obj):
            """Fallback serialiser for objects json.dump can't handle."""
            if isinstance(obj, datetime):
                return obj.isoformat()
            return str(obj)

        try:
            with open(self._persist_path, "w") as f:
                json.dump(payload, f, indent=2, default=_json_default)
        except OSError as exc:
            logger.error("Failed to persist queue: %s", exc)
    def _reap_stale_tasks(self, stale_seconds: int = 600) -> int:
        """Mark IN_PROGRESS tasks as FAILED if they've been running too long.

        Caller must already hold ``_lock``.  Returns the number of reaped
        tasks.  This handles the case where worker threads die (e.g. laptop
        sleep) and tasks get stuck forever in IN_PROGRESS.
        """
        now = datetime.now(timezone.utc)
        reaped = 0
        for task in self._tasks.values():
            if task.status != TaskStatus.IN_PROGRESS:
                continue
            started = task.started_at or task.created_at
            if started is None:
                continue
            elapsed = (now - started).total_seconds()
            if elapsed > stale_seconds:
                task.status = TaskStatus.FAILED
                task.completed_at = now
                task.error = f"Reaped: stuck in IN_PROGRESS for {int(elapsed)}s"
                try:
                    self._queue.remove(task.id)
                except ValueError:
                    pass
                reaped += 1
                logger.warning(
                    "Reaped stale task: id=%s firewall=%s type=%s elapsed=%ds",
                    task.id, task.firewall_id, task.type.value, int(elapsed),
                )
        if reaped:
            self._persist_unlocked()
        return reaped


