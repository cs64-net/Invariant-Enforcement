"""
Task Executor for DCM pfSense APT Manager.

Provides a thread-pool-based executor that dequeues tasks from a TaskQueue
and dispatches them to worker threads.  Features per-firewall deduplication,
timeout enforcement, error isolation, and graceful shutdown.
"""

import threading
import logging
import time
from concurrent.futures import ThreadPoolExecutor, Future
from datetime import datetime, timezone
from typing import Callable, Dict, Optional, Tuple

from dcm_pfsense_apt_manager.core.task_queue import (
    Task,
    TaskQueue,
    TaskStatus,
    TaskType,
)

logger = logging.getLogger(__name__)

# Map TaskType to the MonitoringEngine method name to invoke.
_TASK_METHOD_MAP: Dict[TaskType, str] = {
    TaskType.SCAN: "perform_scan",
    TaskType.BASELINE_CAPTURE: "capture_baseline",
    TaskType.ENFORCEMENT: "enforce_baseline",
    TaskType.MONITORING_START: "start_monitoring",
    TaskType.MONITORING_STOP: "stop_monitoring",
}


class TaskExecutor:
    """
    Concurrent task executor backed by a :class:`ThreadPoolExecutor`.

    A background *dispatch thread* continuously dequeues tasks from the
    :class:`TaskQueue` and submits them to the thread pool.  Per-firewall
    deduplication ensures that at most one task of a given type runs for
    each firewall at any time.
    """

    def __init__(
        self,
        task_queue: TaskQueue,
        engine_provider: Callable[[str], object],
        max_workers: int = 4,
        task_timeout: int = 300,
    ) -> None:
        """
        Args:
            task_queue: The persistent task queue to pull work from.
            engine_provider: ``callable(fw_id) -> MonitoringEngine`` used to
                obtain the engine for a given firewall.
            max_workers: Maximum number of concurrent worker threads.
            task_timeout: Seconds before a running task is considered timed-out.
        """
        self._task_queue = task_queue
        self._engine_provider = engine_provider
        self._max_workers = max_workers
        self._task_timeout = task_timeout

        self._pool = ThreadPoolExecutor(max_workers=max_workers)
        self._dispatch_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        # Per-firewall deduplication: (firewall_id, TaskType) -> task_id
        self._running_tasks: Dict[Tuple[str, TaskType], str] = {}
        self._running_lock = threading.Lock()

        # Per-firewall error counts
        self._error_counts: Dict[str, int] = {}
        self._error_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the dispatch loop and worker pool."""
        if self._dispatch_thread and self._dispatch_thread.is_alive():
            logger.warning("TaskExecutor dispatch loop already running")
            return

        self._stop_event.clear()
        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop,
            daemon=True,
            name="TaskExecutor-dispatch",
        )
        self._dispatch_thread.start()
        logger.info("TaskExecutor started with max_workers=%d", self._max_workers)

    def shutdown(self, timeout: int = 30) -> None:
        """Stop accepting tasks, wait for in-progress work, persist queue.

        Args:
            timeout: Maximum seconds to wait for in-progress tasks.
        """
        logger.info("TaskExecutor shutting down (timeout=%ds)…", timeout)
        self._stop_event.set()

        # Wait for the dispatch thread to exit
        if self._dispatch_thread and self._dispatch_thread.is_alive():
            self._dispatch_thread.join(timeout=5)

        # Shut down the thread pool, waiting for workers to finish
        self._pool.shutdown(wait=True)

        # Persist remaining queue state
        try:
            self._task_queue.persist()
        except Exception:
            logger.error("Failed to persist queue during shutdown", exc_info=True)

        logger.info("TaskExecutor shut down")

    def resize_pool(self, max_workers: int) -> None:
        """Adjust the worker pool size without a full restart.

        Args:
            max_workers: New maximum number of worker threads.
        """
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1")
        self._max_workers = max_workers
        self._pool._max_workers = max_workers
        logger.info("Worker pool resized to max_workers=%d", max_workers)

    def is_running_for(self, firewall_id: str, task_type: TaskType) -> bool:
        """Return ``True`` if a task of *task_type* is in-progress for *firewall_id*."""
        with self._running_lock:
            return (firewall_id, task_type) in self._running_tasks

    def get_active_count(self) -> int:
        """Return the number of currently executing tasks."""
        with self._running_lock:
            return len(self._running_tasks)

    def get_error_count(self, firewall_id: str) -> int:
        """Return the cumulative error count for *firewall_id*."""
        with self._error_lock:
            return self._error_counts.get(firewall_id, 0)

    # ------------------------------------------------------------------
    # Dispatch loop (runs on its own thread)
    # ------------------------------------------------------------------

    def _dispatch_loop(self) -> None:
        """Continuously dequeue tasks and submit them to the thread pool."""
        logger.info("Dispatch loop started")
        while not self._stop_event.is_set():
            task = self._task_queue.dequeue()
            if task is None:
                # No pending work — sleep briefly to avoid busy-waiting
                self._stop_event.wait(timeout=0.1)
                continue

            # --- Per-firewall deduplication check ---
            with self._running_lock:
                key = (task.firewall_id, task.type)
                if key in self._running_tasks:
                    # Same type already running for this firewall — re-queue
                    logger.debug(
                        "Dedup: task %s (%s/%s) already running, re-queuing",
                        task.id, task.firewall_id, task.type.value,
                    )
                    self._task_queue.requeue(task.id)
                    self._stop_event.wait(timeout=0.1)
                    continue

                # Register as running
                self._running_tasks[key] = task.id

            # Transition PENDING → IN_PROGRESS
            self._task_queue.update_task(task.id, TaskStatus.IN_PROGRESS)
            logger.info(
                "Task dispatched: id=%s firewall=%s type=%s PENDING→IN_PROGRESS ts=%s",
                task.id, task.firewall_id, task.type.value,
                datetime.now(timezone.utc).isoformat(),
            )

            # Submit to the thread pool
            future = self._pool.submit(self._execute_task, task)
            future.add_done_callback(lambda f, t=task: self._on_task_done(f, t))

        logger.info("Dispatch loop stopped")

    # ------------------------------------------------------------------
    # Worker execution
    # ------------------------------------------------------------------

    def _execute_task(self, task: Task) -> dict:
        """Run the task on a worker thread and return a result dict.

        This method is submitted to the :class:`ThreadPoolExecutor`.
        The returned dict must be JSON-serialisable so it can be persisted
        and returned via the task status API.
        """
        engine = self._engine_provider(task.firewall_id)
        method_name = _TASK_METHOD_MAP.get(task.type)
        if method_name is None:
            raise ValueError(f"Unknown task type: {task.type}")

        method = getattr(engine, method_name, None)
        if method is None:
            raise AttributeError(
                f"Engine for {task.firewall_id} has no method '{method_name}'"
            )

        # Pass metadata (label, comment) for baseline captures
        if task.type == TaskType.BASELINE_CAPTURE and task.metadata:
            label = task.metadata.get('label', '')
            comment = task.metadata.get('comment', '')
            result = method(label=label, comment=comment)
        else:
            result = method()

        # Convert result to a JSON-serialisable dict
        return self._serialise_result(result)

    @staticmethod
    def _serialise_result(result) -> dict:
        """Convert an engine result into a JSON-safe dict.

        Handles nested dataclasses, datetime objects, and plain dicts.
        """
        if result is None:
            return {"success": True}

        def _convert(obj):
            if obj is None:
                return None
            if isinstance(obj, (str, int, float, bool)):
                return obj
            if isinstance(obj, datetime):
                return obj.isoformat()
            if isinstance(obj, list):
                return [_convert(item) for item in obj]
            if isinstance(obj, dict):
                return {k: _convert(v) for k, v in obj.items()}
            if hasattr(obj, "__dict__"):
                return {
                    k: _convert(v)
                    for k, v in obj.__dict__.items()
                    if not k.startswith("_")
                }
            return str(obj)

        if isinstance(result, dict):
            return _convert(result)

        if hasattr(result, "__dict__"):
            return {
                k: _convert(v)
                for k, v in result.__dict__.items()
                if not k.startswith("_")
            }
        return {"success": True, "result": str(result)}

    # ------------------------------------------------------------------
    # Completion callback
    # ------------------------------------------------------------------

    def _on_task_done(self, future: Future, task: Task) -> None:
        """Handle the completion (or failure) of a submitted task."""
        key = (task.firewall_id, task.type)

        try:
            result = future.result(timeout=self._task_timeout)
            # --- Success ---
            try:
                self._task_queue.update_task(
                    task.id, TaskStatus.COMPLETED, result=result,
                )
            except Exception as persist_err:
                # Result couldn't be persisted (e.g. non-serialisable).
                # Store a safe summary instead so the task doesn't stay stuck.
                logger.warning(
                    "Task result not serialisable for id=%s: %s — storing summary",
                    task.id, persist_err,
                )
                self._task_queue.update_task(
                    task.id, TaskStatus.COMPLETED,
                    result={"success": True, "note": "Result too complex to serialise"},
                )
            logger.info(
                "Task completed: id=%s firewall=%s type=%s IN_PROGRESS→COMPLETED ts=%s",
                task.id, task.firewall_id, task.type.value,
                datetime.now(timezone.utc).isoformat(),
            )
        except TimeoutError:
            error_msg = f"Task timed out after {self._task_timeout}s"
            self._task_queue.update_task(
                task.id, TaskStatus.FAILED, error=error_msg,
            )
            self._increment_error_count(task.firewall_id)
            logger.error(
                "Task timed out: id=%s firewall=%s type=%s IN_PROGRESS→FAILED ts=%s",
                task.id, task.firewall_id, task.type.value,
                datetime.now(timezone.utc).isoformat(),
            )
        except Exception as exc:
            error_msg = str(exc)
            self._task_queue.update_task(
                task.id, TaskStatus.FAILED, error=error_msg,
            )
            self._increment_error_count(task.firewall_id)
            logger.error(
                "Task failed: id=%s firewall=%s type=%s IN_PROGRESS→FAILED error=%s ts=%s",
                task.id, task.firewall_id, task.type.value,
                error_msg, datetime.now(timezone.utc).isoformat(),
            )
        finally:
            # Always remove from the deduplication map
            with self._running_lock:
                self._running_tasks.pop(key, None)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _increment_error_count(self, firewall_id: str) -> None:
        """Bump the per-firewall error counter."""
        with self._error_lock:
            self._error_counts[firewall_id] = (
                self._error_counts.get(firewall_id, 0) + 1
            )
