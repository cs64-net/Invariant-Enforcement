# Design Document: Backend Concurrency Scaling

## Overview

This design introduces a concurrent task execution layer into the DCM pfSense APT Manager. The current architecture processes all firewall operations (scans, baseline captures, enforcement runs, monitoring start/stop) synchronously within Flask request handlers, blocking the web interface until each operation completes. With multiple firewalls, this creates unacceptable latency and prevents parallel work.

The solution adds three new core modules — `TaskQueue`, `TaskExecutor`, and `ConcurrencySettings` — and refactors the monolithic `app.py` (~5500 lines, ~100 routes) into domain-specific Flask Blueprints. API endpoints become non-blocking: they submit tasks to the queue and return immediately with a task ID. The executor runs tasks on a configurable thread pool with per-firewall isolation, timeout enforcement, and graceful shutdown.

Key constraints:
- The UI/frontend remains unchanged — all existing URL paths, HTTP methods, response formats, and status codes are preserved.
- Firewall interaction logic (scanning, baseline capture, enforcement, SSH/HTTP operations) is untouched.
- This is purely a backend architecture improvement.

## Architecture

```mermaid
graph TB
    subgraph "Web Layer (Flask)"
        BP_FW[fw_routes Blueprint]
        BP_HARD[hardening Blueprint]
        BP_SESS[sessions Blueprint]
        BP_BL[blocklist Blueprint]
        BP_BASE[baseline Blueprint]
        BP_MON[monitoring Blueprint]
        BP_TASK[task_routes Blueprint]
        APP[app.py - init, auth, middleware]
    end

    subgraph "Concurrency Layer (NEW)"
        TQ[TaskQueue]
        TE[TaskExecutor]
        CS[ConcurrencySettings]
        TQ_STORE[(task_queue.json)]
    end

    subgraph "Core Layer (unchanged)"
        ME[MonitoringEngine]
        PC[PFSenseClient]
        CM[ConfigurationManager]
        CL[ChangeLogger]
        SM[SettingsManager]
        FR[FirewallRegistry]
    end

    BP_FW -->|submit task| TQ
    BP_MON -->|submit task| TQ
    BP_BASE -->|submit task| TQ
    BP_TASK -->|query status| TQ
    TQ -->|dequeue| TE
    TE -->|execute| ME
    CS -->|configure| TE
    CS -->|configure| TQ
    TE -->|per-firewall| PC
    SM -->|load/save| CS
```

The concurrency layer sits between the web layer and the core layer. Routes that previously called `engine.perform_scan()` directly now call `task_queue.submit(task)` and return the task ID. The `TaskExecutor` pulls tasks from the queue and dispatches them to worker threads, each of which calls the existing `MonitoringEngine` methods.

### Data Flow for a Non-Blocking Operation

```mermaid
sequenceDiagram
    participant UI as Frontend
    participant API as Flask Route
    participant TQ as TaskQueue
    participant TE as TaskExecutor
    participant WT as WorkerThread
    participant ME as MonitoringEngine

    UI->>API: POST /fw/<fw_id>/scan
    API->>TQ: submit(Task(type=scan, fw_id))
    TQ-->>API: task_id
    API-->>UI: {task_id, status: "pending"}
    
    TE->>TQ: dequeue()
    TQ-->>TE: Task
    TE->>WT: assign(Task)
    WT->>ME: perform_scan()
    ME-->>WT: ScanResult
    WT->>TQ: update(task_id, status=completed, result)
    
    UI->>API: GET /api/tasks/<task_id>
    API->>TQ: get_task(task_id)
    TQ-->>API: Task(status=completed, result)
    API-->>UI: {status: "completed", result: {...}}
```

## Components and Interfaces

### 1. Task (dataclass)

```python
@dataclass
class Task:
    id: str                    # UUID
    type: TaskType             # Enum: SCAN, BASELINE_CAPTURE, ENFORCEMENT, MONITORING_START, MONITORING_STOP
    firewall_id: str           # Target firewall
    status: TaskStatus         # Enum: PENDING, IN_PROGRESS, COMPLETED, FAILED
    created_at: datetime       # Submission timestamp
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    result: Optional[Dict[str, Any]]  # Operation result payload
    error: Optional[str]       # Error message if failed
```

### 2. TaskQueue

Location: `dcm_pfsense_apt_manager/core/task_queue.py`

```python
class TaskQueue:
    def __init__(self, persist_path: str, max_size: int = 100):
        """Initialize with path for JSON persistence and max queue size."""
    
    def submit(self, task_type: TaskType, firewall_id: str) -> Task:
        """Create and enqueue a new task. Returns the task with assigned ID.
        Raises QueueFullError if at capacity."""
    
    def dequeue(self) -> Optional[Task]:
        """Remove and return the next pending task (FIFO). Returns None if empty."""
    
    def update_task(self, task_id: str, status: TaskStatus, 
                    result: Optional[Dict] = None, error: Optional[str] = None) -> None:
        """Update task status and optionally set result/error."""
    
    def get_task(self, task_id: str) -> Optional[Task]:
        """Retrieve a task by ID."""
    
    def list_tasks(self, status: Optional[TaskStatus] = None, 
                   firewall_id: Optional[str] = None,
                   task_type: Optional[TaskType] = None) -> List[Task]:
        """List tasks with optional filters."""
    
    def get_stats(self) -> Dict[str, int]:
        """Return counts: pending, in_progress, completed, failed, queue_depth."""
    
    def persist(self) -> None:
        """Write all tasks to disk (called on shutdown and after state changes)."""
    
    def load(self) -> None:
        """Load persisted tasks from disk. Re-queue any that were in_progress."""
```

All public methods use a `threading.Lock` internally. The queue is backed by a Python `collections.deque` for FIFO ordering and a `dict` for O(1) lookup by task ID.

### 3. TaskExecutor

Location: `dcm_pfsense_apt_manager/core/task_executor.py`

```python
class TaskExecutor:
    def __init__(self, task_queue: TaskQueue, engine_provider: Callable, 
                 max_workers: int = 4, task_timeout: int = 300):
        """
        engine_provider: callable(fw_id) -> MonitoringEngine
        """
    
    def start(self) -> None:
        """Start the executor's dispatch loop and worker pool."""
    
    def shutdown(self, timeout: int = 30) -> None:
        """Stop accepting tasks, wait for in-progress tasks, persist queue."""
    
    def resize_pool(self, max_workers: int) -> None:
        """Adjust worker pool size without restart."""
    
    def is_running_for(self, firewall_id: str, task_type: TaskType) -> bool:
        """Check if a task of the given type is already running for this firewall."""
    
    def get_active_count(self) -> int:
        """Return number of currently executing tasks."""
```

The executor uses `concurrent.futures.ThreadPoolExecutor` for the worker pool. A separate dispatch thread continuously dequeues tasks and submits them to the pool. Per-firewall deduplication is enforced via a `_running_tasks: Dict[Tuple[str, TaskType], str]` map protected by a lock.

### 4. ConcurrencySettings

Integrated into the existing `SettingsManager` / `Settings` dataclass rather than a separate module, to keep settings unified.

New fields added to `Settings`:

```python
# Concurrency settings (added to existing Settings dataclass)
max_workers: int = 4          # min=1, max=32
max_queue_size: int = 100     # min=10, max=1000
task_timeout: int = 300       # min=30, max=3600 (seconds)
```

Validation is added to `SettingsManager._validate_settings()` to enforce min/max bounds.

### 5. Flask Blueprint Refactoring

The monolithic `app.py` is split into domain-specific Blueprints:

| Blueprint | File | Routes Moved |
|-----------|------|-------------|
| `hardening_bp` | `web/hardening_routes.py` | SSH checks, pfctl, DNS, NTP, users, crontab, etc. |
| `sessions_bp` | `web/sessions_routes.py` | Live sessions, session history, kick/block, monitor settings |
| `blocklist_bp` | `web/blocklist_routes.py` | Blocklist CRUD, whitelist CRUD, audit log |
| `baseline_bp` | `web/baseline_routes.py` | Baseline capture, list, compare, download, PHP baselines |
| `monitoring_bp` | `web/monitoring_routes.py` | Start/stop monitoring, toggle enforcement, reconnect |
| `task_bp` | `web/task_routes.py` | NEW: task status, task history, queue stats |
| `fw_bp` | `web/fw_routes.py` | Already exists — per-firewall scoped routes |

The core `app.py` retains only:
- Flask app creation and configuration
- Authentication setup (HTTPBasicAuth)
- Blueprint registration
- Context processors and shared middleware
- Health check endpoint
- Sound/notification endpoints

### 6. Thread-Safe Engine Cache

The existing `_fw_engines` dict and `_fw_engines_lock` pattern in `app.py` is extracted into a dedicated `EngineCache` class:

```python
class EngineCache:
    def __init__(self, registry: FirewallRegistry, cooldown: int = 30):
        self._engines: Dict[str, MonitoringEngine] = {}
        self._lock = threading.Lock()
        self._failures: Dict[str, float] = {}
    
    def get_engine(self, fw_id: str) -> MonitoringEngine:
        """Thread-safe engine retrieval with double-check locking."""
    
    def reset_engine(self, fw_id: str) -> None:
        """Stop and remove an engine."""
    
    def shutdown_all(self) -> None:
        """Stop all engines (used during graceful shutdown)."""
```

This is passed to the `TaskExecutor` as the `engine_provider`.

### 7. Thread-Safe ChangeLogger

The existing `ChangeLogger._write_entry()` method uses bare `open()` without locking. A `threading.Lock` per logger instance is added to prevent interleaved writes when multiple worker threads log concurrently for different firewalls sharing the same logger (unlikely but possible) or the same firewall.

### 8. Task Routes Blueprint

```python
# web/task_routes.py
task_bp = Blueprint('tasks', __name__)

@task_bp.route('/api/tasks/<task_id>', methods=['GET'])
def get_task_status(task_id): ...

@task_bp.route('/api/tasks', methods=['GET'])  
def list_tasks(): ...  # query params: status, firewall_id, task_type

@task_bp.route('/api/tasks/stats', methods=['GET'])
def get_queue_stats(): ...  # queue depth, active workers, completed/failed counts

@task_bp.route('/api/fw/<fw_id>/tasks', methods=['GET'])
def get_firewall_tasks(fw_id): ...  # task history for a specific firewall
```

## Data Models

### Task State Machine

```mermaid
stateDiagram-v2
    [*] --> PENDING: submit()
    PENDING --> IN_PROGRESS: dequeue + assign to worker
    IN_PROGRESS --> COMPLETED: operation succeeds
    IN_PROGRESS --> FAILED: exception / timeout
    FAILED --> [*]
    COMPLETED --> [*]
```

### TaskType Enum

```python
class TaskType(str, Enum):
    SCAN = "scan"
    BASELINE_CAPTURE = "baseline_capture"
    ENFORCEMENT = "enforcement"
    MONITORING_START = "monitoring_start"
    MONITORING_STOP = "monitoring_stop"
```

### TaskStatus Enum

```python
class TaskStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
```

### Persistence Format (task_queue.json)

```json
{
  "tasks": [
    {
      "id": "a1b2c3d4-...",
      "type": "scan",
      "firewall_id": "fw01",
      "status": "pending",
      "created_at": "2025-01-15T10:30:00Z",
      "started_at": null,
      "completed_at": null,
      "result": null,
      "error": null
    }
  ]
}
```

On startup, any tasks with `status: "in_progress"` are reset to `"pending"` and re-queued, since the worker that was executing them no longer exists.

### Settings Persistence (additions to existing config.json)

```json
{
  "max_workers": 4,
  "max_queue_size": 100,
  "task_timeout": 300
}
```

These fields are added to the existing `Settings` dataclass and persisted via the existing `SettingsManager`.


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Task persistence round-trip

*For any* set of tasks in any combination of statuses (pending, in_progress, completed, failed), persisting the queue to disk and reloading it should produce an equivalent set of tasks, with the exception that any tasks that were `in_progress` are reset to `pending` (since the worker that was executing them no longer exists).

**Validates: Requirements 1.1, 3.6, 8.3, 8.4**

### Property 2: New task invariants

*For any* task type and firewall ID, when a task is submitted to the queue, the returned task should have: (a) a non-empty unique ID that differs from all other task IDs in the queue, (b) a `created_at` timestamp that is not before the submission time, and (c) a status of `"pending"`.

**Validates: Requirements 1.2, 1.3**

### Property 3: FIFO ordering

*For any* sequence of N tasks submitted to the queue, dequeuing N tasks should return them in the exact same order they were submitted (by `created_at` timestamp and insertion order).

**Validates: Requirements 1.4, 1.5**

### Property 4: Queue capacity enforcement

*For any* configured `max_queue_size` (within valid range), after submitting exactly `max_queue_size` tasks, the next submission should raise a `QueueFullError`, and the queue should still contain exactly `max_queue_size` tasks unchanged.

**Validates: Requirements 1.6**

### Property 5: Task completion state invariants

*For any* task that transitions to `completed` or `failed`, the task should have: (a) a non-null `completed_at` timestamp that is not before `created_at`, (b) a `started_at` timestamp that is not before `created_at` and not after `completed_at`, and (c) if `failed`, a non-empty `error` string.

**Validates: Requirements 1.7**

### Property 6: Task filtering accuracy

*For any* set of tasks with varying statuses, firewall IDs, and task types, filtering by any combination of these fields should return exactly the tasks that match all specified filter criteria, and no others.

**Validates: Requirements 1.8, 9.3**

### Property 7: Worker pool concurrency limit

*For any* configured `max_workers` value, the number of tasks in `in_progress` status at any point in time should never exceed `max_workers`.

**Validates: Requirements 2.1**

### Property 8: Per-firewall same-type deduplication

*For any* firewall ID and task type, at most one task of that type for that firewall should be in `in_progress` status at any point in time. A second submission of the same type for the same firewall while one is running should either be queued (not started until the first completes) or rejected.

**Validates: Requirements 2.3**

### Property 9: Settings validation rejects out-of-range values

*For any* integer value below the defined minimum (max_workers < 1, max_queue_size < 10, task_timeout < 30) or above the defined maximum (max_workers > 32, max_queue_size > 1000, task_timeout > 3600), the settings manager should reject the update and raise a validation error, leaving the existing settings unchanged.

**Validates: Requirements 3.4**

### Property 10: Async operation submission returns task reference

*For any* firewall operation type (scan, baseline capture, enforcement) and any valid firewall ID, submitting the operation via the API should return a JSON response containing a non-empty `task_id` string and a `status` field equal to `"pending"`, with an HTTP 200 status code.

**Validates: Requirements 4.1, 4.2, 4.3**

### Property 11: Status endpoint returns correct task state

*For any* task in any status, querying the status endpoint with that task's ID should return a JSON response containing the task's current `status`, `task_id`, `type`, and `firewall_id`. If the task is `completed`, the response should also include a non-null `result` field.

**Validates: Requirements 4.4, 4.6**

### Property 12: Per-firewall fault isolation

*For any* set of firewalls with concurrent tasks, if a task for one firewall fails (exception or timeout), tasks for all other firewalls should continue to execute and complete successfully, and the executor should remain operational.

**Validates: Requirements 5.2, 5.3, 2.6**

### Property 13: Per-firewall error count isolation

*For any* two distinct firewalls, incrementing the error count for one firewall should not change the error count for the other firewall. The error count for a firewall should equal exactly the number of failed tasks for that firewall.

**Validates: Requirements 5.4**

### Property 14: URL path preservation after refactoring

*For any* URL path and HTTP method that existed in the application before the Blueprint refactoring, the same path and method should still be registered and routable after the refactoring.

**Validates: Requirements 6.3**

### Property 15: Concurrent queue operations preserve all tasks

*For any* N threads concurrently submitting tasks to the queue, after all submissions complete, the queue should contain exactly N tasks (assuming capacity allows), with no duplicates and no lost submissions.

**Validates: Requirements 7.2**

### Property 16: Concurrent log writes produce valid entries

*For any* N threads concurrently writing log entries to the same ChangeLogger, every line in the resulting log file should be a complete, valid JSON object (no interleaved or truncated lines), and the total number of lines should equal N.

**Validates: Requirements 7.3**

### Property 17: Concurrent settings writes produce valid file

*For any* N threads concurrently writing settings via SettingsManager, the resulting settings file should always be valid JSON representing a complete Settings object (no partial writes or corruption).

**Validates: Requirements 7.4**

### Property 18: Stats endpoint accuracy

*For any* state of the task queue, the stats endpoint should return counts where `pending + in_progress + completed + failed` equals the total number of tasks, and each individual count matches the actual number of tasks in that status.

**Validates: Requirements 9.1**

### Property 19: State transition logging

*For any* task state transition (pending → in_progress, in_progress → completed, in_progress → failed), the system should produce a log entry containing the task ID, firewall ID, task type, new status, and a timestamp.

**Validates: Requirements 9.2**

## Error Handling

### Task Execution Errors

| Error Scenario | Handling |
|---|---|
| Unhandled exception in worker thread | Catch at executor level, set task status to `failed`, log full traceback, return worker to pool |
| Task timeout exceeded | Cancel via `Future.cancel()` + thread interrupt, set status to `failed` with `"timeout"` error |
| MonitoringEngine creation failure | Set task status to `failed` with connection error, increment per-firewall error count, apply retry cooldown |
| Queue full on submission | Return HTTP 429 with `{"error": "queue_full", "queue_size": N}` |
| Invalid task ID on status query | Return HTTP 404 with `{"error": "task_not_found"}` |
| Settings validation failure | Return HTTP 400 with `{"error": "validation_error", "details": {...}}` |

### Shutdown Errors

- If in-progress tasks don't complete within 30 seconds, force-terminate workers and persist remaining tasks as `pending`.
- If persistence fails during shutdown, log the error and attempt a fallback write to a `.bak` file.

### Thread Safety Error Prevention

- All shared state access uses `threading.Lock` or `threading.RLock`.
- The `EngineCache` uses double-check locking to minimize lock contention.
- The `ChangeLogger` uses a per-instance lock for `_write_entry()`.
- The `SettingsManager` uses `fcntl.flock()` (or `msvcrt.locking()` on Windows) for file-level locking.

### Backward Compatibility Errors

- If a Blueprint route handler encounters an error, it returns the same error format as the original monolithic handler (JSON with `success: false` and `error` string).
- The task-based endpoints add new response fields (`task_id`, `status`) but preserve all existing fields in the completion result.

## Testing Strategy

### Testing Framework

- **Unit/Integration tests**: `pytest`
- **Property-based tests**: `hypothesis` (Python's standard PBT library)
- **Concurrency tests**: `hypothesis` with `threading` for concurrent property verification

### Property-Based Testing Configuration

- Each property test runs a minimum of 100 iterations (`@settings(max_examples=100)`)
- Each test is tagged with a comment referencing the design property:
  ```python
  # Feature: backend-concurrency-scaling, Property 1: Task persistence round-trip
  ```
- Each correctness property is implemented by a single `@given(...)` test function
- Generators produce random `Task` objects, `TaskType` values, `TaskStatus` values, firewall IDs, and settings values

### Test Organization

```
tests/
├── conftest.py                    # Shared fixtures (TaskQueue, TaskExecutor, mock engines)
├── test_task_queue.py             # Properties 1-6, 15
├── test_task_executor.py          # Properties 7, 8, 12, 13
├── test_concurrency_settings.py   # Property 9
├── test_task_routes.py            # Properties 10, 11, 18
├── test_thread_safety.py          # Properties 15, 16, 17
├── test_state_transitions.py      # Property 5, 19
└── test_blueprint_compat.py       # Property 14
```

### Unit Tests (specific examples and edge cases)

Unit tests complement property tests by covering:
- Empty queue operations (dequeue from empty queue returns None)
- Task timeout with exact boundary values (task completes at exactly timeout seconds)
- Shutdown with zero in-progress tasks (immediate shutdown)
- Shutdown with tasks that exceed the 30-second grace period
- Blueprint registration verification (all expected blueprints are registered)
- Settings defaults (new Settings() has correct default concurrency values)
- Malformed persistence file recovery (corrupted JSON on load)
- Task ID not found returns 404
- Queue full returns 429
- Exception types in worker threads (various exception subclasses)

### Property Tests (universal properties)

Property tests use `hypothesis` strategies to generate:
- Random `Task` instances with valid field combinations
- Random sequences of submit/dequeue operations
- Random concurrency settings within and outside valid ranges
- Random filter combinations for task queries
- Random concurrent access patterns (multiple threads)

Each property test directly implements one of the 19 correctness properties defined above, using the tag format:
```python
# Feature: backend-concurrency-scaling, Property N: <property title>
```
