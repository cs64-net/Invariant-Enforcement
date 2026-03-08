# Implementation Plan: Backend Concurrency Scaling

## Overview

Incrementally build the concurrent task execution layer: start with core data models and the task queue, add the executor with thread pool, integrate concurrency settings, extract Flask Blueprints from the monolithic app.py, add thread safety to shared state, wire everything together with non-blocking API endpoints, and finish with graceful shutdown and observability.

## Tasks

- [x] 1. Create Task data model, enums, and TaskQueue
  - [x] 1.1 Create Task dataclass, TaskType enum, TaskStatus enum, and QueueFullError in `dcm_pfsense_apt_manager/core/task_queue.py`
    - Define `TaskType(str, Enum)` with values: SCAN, BASELINE_CAPTURE, ENFORCEMENT, MONITORING_START, MONITORING_STOP
    - Define `TaskStatus(str, Enum)` with values: PENDING, IN_PROGRESS, COMPLETED, FAILED
    - Define `Task` dataclass with fields: id, type, firewall_id, status, created_at, started_at, completed_at, result, error
    - Add `to_dict()` and `from_dict()` methods for JSON serialization
    - Define `QueueFullError(Exception)`
    - _Requirements: 1.2, 1.3, 1.7_

  - [x] 1.2 Implement TaskQueue class with thread-safe operations and JSON persistence
    - `__init__(self, persist_path, max_size=100)` with `threading.Lock`, `collections.deque`, and `dict` for O(1) lookup
    - `submit(task_type, firewall_id) -> Task` — assign UUID, set status PENDING, record created_at, enforce max_size, persist
    - `dequeue() -> Optional[Task]` — return next PENDING task in FIFO order, return None if empty
    - `update_task(task_id, status, result=None, error=None)` — update status, set started_at/completed_at timestamps, persist
    - `get_task(task_id) -> Optional[Task]` — lookup by ID
    - `list_tasks(status=None, firewall_id=None, task_type=None) -> List[Task]` — filtered listing
    - `get_stats() -> Dict[str, int]` — counts by status
    - `persist()` — write all tasks to JSON file
    - `load()` — read tasks from JSON, reset any IN_PROGRESS tasks to PENDING
    - All public methods must acquire the lock
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 7.2, 8.3, 8.4_

  - [x] 1.3 Write property tests for TaskQueue
    - **Property 1: Task persistence round-trip** — persist and reload produces equivalent tasks, with IN_PROGRESS reset to PENDING
    - **Validates: Requirements 1.1, 3.6, 8.3, 8.4**

  - [x] 1.4 Write property test for new task invariants
    - **Property 2: New task invariants** — submitted task has unique non-empty ID, created_at not before submission, status PENDING
    - **Validates: Requirements 1.2, 1.3**

  - [x] 1.5 Write property test for FIFO ordering
    - **Property 3: FIFO ordering** — N submitted tasks dequeue in submission order
    - **Validates: Requirements 1.4, 1.5**

  - [x] 1.6 Write property test for queue capacity enforcement
    - **Property 4: Queue capacity enforcement** — after max_size submissions, next raises QueueFullError, queue unchanged
    - **Validates: Requirements 1.6**

  - [x] 1.7 Write property test for task completion state invariants
    - **Property 5: Task completion state invariants** — completed/failed tasks have valid timestamps and error strings
    - **Validates: Requirements 1.7**

  - [x] 1.8 Write property test for task filtering accuracy
    - **Property 6: Task filtering accuracy** — filtering by status/firewall_id/task_type returns exactly matching tasks
    - **Validates: Requirements 1.8, 9.3**

- [x] 2. Checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 3. Add concurrency settings to SettingsManager
  - [x] 3.1 Extend Settings dataclass and SettingsManager validation
    - Add `max_workers: int = 4`, `max_queue_size: int = 100`, `task_timeout: int = 300` to `Settings` dataclass in `dcm_pfsense_apt_manager/core/settings_manager.py`
    - Add validation in `_validate_settings()`: max_workers (min=1, max=32), max_queue_size (min=10, max=1000), task_timeout (min=30, max=3600)
    - Add concurrency section to `save_settings()` JSON output and `load_settings()` parsing
    - Add file-level locking to `save_settings()` and `load_settings()` using `fcntl.flock()` (with `msvcrt` fallback on Windows)
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.6, 7.4_

  - [x] 3.2 Write property test for settings validation
    - **Property 9: Settings validation rejects out-of-range values** — out-of-range concurrency values are rejected, existing settings unchanged
    - **Validates: Requirements 3.4**

  - [x] 3.3 Write property test for concurrent settings writes
    - **Property 17: Concurrent settings writes produce valid file** — N concurrent writes always produce valid JSON
    - **Validates: Requirements 7.4**

- [x] 4. Implement thread-safe EngineCache and ChangeLogger
  - [x] 4.1 Create EngineCache class in `dcm_pfsense_apt_manager/core/engine_cache.py`
    - `__init__(self, registry: FirewallRegistry, cooldown: int = 30)` with `threading.Lock`, `_engines` dict, `_failures` dict
    - `get_engine(fw_id) -> MonitoringEngine` — thread-safe retrieval with double-check locking pattern
    - `reset_engine(fw_id)` — stop and remove an engine under lock
    - `shutdown_all()` — stop all engines for graceful shutdown
    - _Requirements: 7.1_

  - [x] 4.2 Add thread safety to ChangeLogger in `dcm_pfsense_apt_manager/core/change_logger.py`
    - Add `threading.Lock` instance in `__init__`
    - Wrap `_write_entry()` body with lock acquisition
    - _Requirements: 7.3_

  - [x] 4.3 Write property test for concurrent log writes
    - **Property 16: Concurrent log writes produce valid entries** — N threads writing concurrently produce N complete valid JSON lines
    - **Validates: Requirements 7.3**

- [x] 5. Checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 6. Implement TaskExecutor
  - [x] 6.1 Create TaskExecutor class in `dcm_pfsense_apt_manager/core/task_executor.py`
    - `__init__(self, task_queue, engine_provider, max_workers=4, task_timeout=300)` with `ThreadPoolExecutor`, dispatch thread, `_running_tasks` dict with lock
    - `start()` — launch dispatch loop thread that continuously dequeues tasks and submits to pool
    - `shutdown(timeout=30)` — stop accepting tasks, wait for in-progress tasks, persist queue
    - `resize_pool(max_workers)` — adjust pool size without restart
    - `is_running_for(firewall_id, task_type) -> bool` — check per-firewall deduplication map
    - `get_active_count() -> int` — count of currently executing tasks
    - Dispatch loop: dequeue task, check deduplication, update status to IN_PROGRESS, submit to pool, handle result/error/timeout
    - Per-firewall deduplication via `_running_tasks: Dict[Tuple[str, TaskType], str]`
    - Timeout enforcement using `Future.result(timeout=task_timeout)`
    - Error handling: catch exceptions, set task FAILED, log error, return worker to pool
    - Log state transitions (PENDING→IN_PROGRESS, IN_PROGRESS→COMPLETED/FAILED) with task ID, firewall ID, type, timestamp
    - Maintain per-firewall error counts
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 3.5, 5.1, 5.2, 5.3, 5.4, 8.1, 8.2, 9.2_

  - [x] 6.2 Write property test for worker pool concurrency limit
    - **Property 7: Worker pool concurrency limit** — in_progress tasks never exceed max_workers
    - **Validates: Requirements 2.1**

  - [x] 6.3 Write property test for per-firewall deduplication
    - **Property 8: Per-firewall same-type deduplication** — at most one task of same type per firewall in_progress at any time
    - **Validates: Requirements 2.3**

  - [x] 6.4 Write property test for per-firewall fault isolation
    - **Property 12: Per-firewall fault isolation** — failure on one firewall does not affect tasks for other firewalls
    - **Validates: Requirements 5.2, 5.3, 2.6**

  - [x] 6.5 Write property test for per-firewall error count isolation
    - **Property 13: Per-firewall error count isolation** — error counts are independent per firewall
    - **Validates: Requirements 5.4**

  - [x] 6.6 Write property test for state transition logging
    - **Property 19: State transition logging** — each state transition produces a log entry with task ID, firewall ID, type, status, timestamp
    - **Validates: Requirements 9.2**

  - [x] 6.7 Write property test for concurrent queue operations
    - **Property 15: Concurrent queue operations preserve all tasks** — N concurrent submissions produce exactly N tasks
    - **Validates: Requirements 7.2**

- [x] 7. Checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 8. Refactor app.py into domain-specific Flask Blueprints
  - [x] 8.1 Create hardening_routes Blueprint in `dcm_pfsense_apt_manager/web/hardening_routes.py`
    - Extract SSH checks, pfctl, DNS, NTP, users, crontab routes from `app.py`
    - Register as `hardening_bp` Blueprint
    - Preserve all existing URL paths, HTTP methods, response formats, and status codes
    - _Requirements: 6.1, 6.3, 6.4_

  - [x] 8.2 Create sessions_routes Blueprint in `dcm_pfsense_apt_manager/web/sessions_routes.py`
    - Extract live sessions, session history, kick/block, monitor settings routes from `app.py`
    - Register as `sessions_bp` Blueprint
    - Preserve all existing URL paths, HTTP methods, response formats, and status codes
    - _Requirements: 6.1, 6.3, 6.4_

  - [x] 8.3 Create blocklist_routes Blueprint in `dcm_pfsense_apt_manager/web/blocklist_routes.py`
    - Extract blocklist CRUD, whitelist CRUD, audit log routes from `app.py`
    - Register as `blocklist_bp` Blueprint
    - Preserve all existing URL paths, HTTP methods, response formats, and status codes
    - _Requirements: 6.1, 6.3, 6.4_

  - [x] 8.4 Create baseline_routes Blueprint in `dcm_pfsense_apt_manager/web/baseline_routes.py`
    - Extract baseline capture, list, compare, download, PHP baselines routes from `app.py`
    - Convert baseline capture to non-blocking: submit task to TaskQueue, return task_id
    - Preserve all existing URL paths, HTTP methods, response formats, and status codes
    - _Requirements: 6.1, 6.3, 6.4, 4.2, 4.5_

  - [x] 8.5 Create monitoring_routes Blueprint in `dcm_pfsense_apt_manager/web/monitoring_routes.py`
    - Extract start/stop monitoring, toggle enforcement, reconnect routes from `app.py`
    - Convert monitoring start/stop to non-blocking: submit task to TaskQueue, return task_id
    - Preserve all existing URL paths, HTTP methods, response formats, and status codes
    - _Requirements: 6.1, 6.3, 6.4, 4.5_

  - [x] 8.6 Create task_routes Blueprint in `dcm_pfsense_apt_manager/web/task_routes.py`
    - `GET /api/tasks/<task_id>` — return task status, progress, result
    - `GET /api/tasks` — list tasks with query params: status, firewall_id, task_type
    - `GET /api/tasks/stats` — queue depth, active workers, completed/failed counts
    - `GET /api/fw/<fw_id>/tasks` — task history for a specific firewall
    - Return 404 for unknown task_id, 429 when queue full on submission
    - _Requirements: 4.4, 4.6, 9.1, 9.3_

  - [x] 8.7 Refactor app.py to register Blueprints and retain only initialization
    - Keep Flask app creation, configuration, authentication setup (HTTPBasicAuth)
    - Keep context processors, shared middleware, health check, sound/notification endpoints
    - Register all Blueprints: fw_bp, hardening_bp, sessions_bp, blocklist_bp, baseline_bp, monitoring_bp, task_bp
    - Initialize TaskQueue, TaskExecutor, EngineCache as app-level singletons
    - Wire EngineCache as engine_provider for TaskExecutor
    - Load concurrency settings from SettingsManager and pass to TaskQueue/TaskExecutor
    - _Requirements: 6.2, 6.5_

  - [x] 8.8 Write property test for URL path preservation
    - **Property 14: URL path preservation after refactoring** — all pre-refactoring URL paths and methods remain registered and routable
    - **Validates: Requirements 6.3**

- [x] 9. Checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 10. Wire non-blocking scan and enforcement endpoints
  - [x] 10.1 Convert scan endpoint in fw_routes to non-blocking
    - Modify scan route to submit a SCAN task to TaskQueue and return immediately with `{task_id, status: "pending"}`
    - Preserve existing response JSON structure in the completion result
    - _Requirements: 4.1, 4.5_

  - [x] 10.2 Convert enforcement endpoint in fw_routes to non-blocking
    - Modify enforcement route to submit an ENFORCEMENT task to TaskQueue and return immediately with `{task_id, status: "pending"}`
    - Preserve existing response JSON structure in the completion result
    - _Requirements: 4.3, 4.5_

  - [x] 10.3 Write property test for async operation submission
    - **Property 10: Async operation submission returns task reference** — API returns non-empty task_id and status "pending" with HTTP 200
    - **Validates: Requirements 4.1, 4.2, 4.3**

  - [x] 10.4 Write property test for status endpoint correctness
    - **Property 11: Status endpoint returns correct task state** — status endpoint returns correct task fields for any status
    - **Validates: Requirements 4.4, 4.6**

  - [x] 10.5 Write property test for stats endpoint accuracy
    - **Property 18: Stats endpoint accuracy** — stats counts sum to total tasks and match actual per-status counts
    - **Validates: Requirements 9.1**

- [x] 11. Implement graceful shutdown
  - [x] 11.1 Add shutdown signal handling in app.py
    - Register `atexit` and/or signal handlers (SIGTERM, SIGINT) to call `TaskExecutor.shutdown(timeout=30)`
    - On shutdown: stop accepting new tasks, wait for in-progress tasks, persist queue, call `EngineCache.shutdown_all()`
    - On startup: call `TaskQueue.load()` to reload persisted pending tasks
    - _Requirements: 8.1, 8.2, 8.3, 8.4_

- [x] 12. Add test fixtures and shared test configuration
  - [x] 12.1 Create `tests/conftest.py` with shared fixtures
    - Fixtures for: temporary TaskQueue with temp persist path, mock EngineCache, mock MonitoringEngine, TaskExecutor with mock engine_provider, Flask test client with all Blueprints registered
    - Configure hypothesis settings (max_examples=100)
    - _Requirements: all (testing infrastructure)_

- [x] 13. Final checkpoint — Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- Property tests validate universal correctness properties from the design document
- The UI/frontend remains completely unchanged — all existing URL paths, HTTP methods, response formats, and status codes are preserved
- Firewall interaction logic (scanning, baseline capture, enforcement, SSH/HTTP operations) is untouched
