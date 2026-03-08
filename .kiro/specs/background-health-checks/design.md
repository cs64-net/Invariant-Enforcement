# Design Document: Background Health Checks

## Overview

This design replaces the per-client browser polling model for SSH and HTTP health checks with a server-side background scheduler. Currently, each browser tab independently fires check requests on a 20-second `setInterval`, meaning N users viewing the same firewall produce N redundant check requests. The new architecture runs checks once on the server, caches results in a thread-safe store, and serves all clients from the cache.

The solution introduces two new core modules — `HealthCheckScheduler` and `HealthCheckCache` — and a new `health_check_routes` Blueprint. The scheduler runs as a daemon thread, iterating over all registered firewalls at a configurable interval, executing the same TCP-socket (SSH) and HTTPS-then-HTTP HEAD (HTTP) logic that exists today. Results are written to the cache, which all API consumers read from. Per-firewall, per-check-type cooldown logic prevents hammering unreachable firewalls.

Key constraints:
- The actual SSH and HTTP check logic (socket connect, HEAD request, timeouts, SSL handling) remains identical to the existing `fw_check_ssh` and `fw_check_http` route handlers.
- The existing `/api/connectivity/http` and `/api/connectivity/ssh` endpoints are updated to read from the cache instead of performing live checks.
- New `GET /api/health-checks` and `GET /api/health-checks/<fw_id>` endpoints are added for bulk and per-firewall cached results.
- Settings for interval and cooldown are added to the existing `Settings` dataclass and persisted via `SettingsManager`.

## Architecture

```mermaid
graph TB
    subgraph "Web Layer (Flask)"
        HC_ROUTES[health_check_routes Blueprint]
        FW_ROUTES[fw_routes Blueprint]
        APP[app.py - init, shutdown]
        DASH_FW[Firewall Dashboard Template]
        DASH_LIST[Firewalls List Template]
    end

    subgraph "Health Check Layer (NEW)"
        HCS[HealthCheckScheduler]
        HCC[HealthCheckCache]
    end

    subgraph "Core Layer (existing)"
        FR[FirewallRegistry]
        SM[SettingsManager]
    end

    APP -->|create & start| HCS
    APP -->|shutdown| HCS
    HCS -->|read firewalls| FR
    HCS -->|read settings per-fw| SM
    HCS -->|write results| HCC
    HC_ROUTES -->|read results| HCC
    FW_ROUTES -->|read results| HCC
    DASH_FW -->|poll API| HC_ROUTES
    DASH_LIST -->|poll API| HC_ROUTES
    HCS -->|read interval/cooldown| SM
```

### Data Flow for a Health Check Cycle

```mermaid
sequenceDiagram
    participant Timer as Scheduler Thread
    participant FR as FirewallRegistry
    participant SM as SettingsManager
    participant Net as Network (SSH/HTTP)
    participant Cache as HealthCheckCache
    participant API as health_check_routes
    participant UI as Dashboard

    Timer->>FR: list_firewalls()
    FR-->>Timer: [fw1, fw2, ...]
    loop For each firewall
        Timer->>SM: load_settings(fw_id)
        SM-->>Timer: Settings (host, ssh_port)
        Timer->>Cache: is_in_cooldown(fw_id, "ssh")?
        Cache-->>Timer: no
        Timer->>Net: TCP connect(host, ssh_port, timeout=5)
        Net-->>Timer: success/failure
        Timer->>Cache: update(fw_id, "ssh", result)
        Timer->>Cache: is_in_cooldown(fw_id, "http")?
        Cache-->>Timer: no
        Timer->>Net: HEAD https://host/ (timeout=5)
        Net-->>Timer: success/failure
        Timer->>Cache: update(fw_id, "http", result)
    end

    UI->>API: GET /api/health-checks
    API->>Cache: get_all()
    Cache-->>API: {fw1: {ssh: ..., http: ...}, ...}
    API-->>UI: JSON response with age
```

## Components and Interfaces

### 1. HealthCheckResult (dataclass)

```python
@dataclass
class HealthCheckResult:
    status: str          # "online", "offline", "error", "pending"
    timestamp: float     # time.time() when check completed
    error: Optional[str] # Error detail when status is "offline" or "error"
    extra: Optional[Dict[str, Any]]  # e.g. {"protocol": "HTTPS", "response_code": 200, "port": 22}
```

### 2. HealthCheckCache

Location: `dcm_pfsense_apt_manager/core/health_check_cache.py`

Follows the same thread-safe pattern as `EngineCache` — a `threading.Lock` protecting a dict of results.

```python
class HealthCheckCache:
    def __init__(self):
        self._lock = threading.Lock()
        self._results: Dict[str, Dict[str, HealthCheckResult]] = {}
        # _results[fw_id]["ssh"] = HealthCheckResult(...)
        # _results[fw_id]["http"] = HealthCheckResult(...)
        self._cooldowns: Dict[Tuple[str, str], float] = {}
        # _cooldowns[(fw_id, "ssh")] = timestamp when cooldown expires

    def update(self, fw_id: str, check_type: str, result: HealthCheckResult) -> None:
        """Atomically update the cached result for a firewall/check-type."""

    def get(self, fw_id: str) -> Optional[Dict[str, HealthCheckResult]]:
        """Return cached SSH and HTTP results for a firewall, or None."""

    def get_all(self) -> Dict[str, Dict[str, HealthCheckResult]]:
        """Return all cached results for all firewalls."""

    def remove(self, fw_id: str) -> None:
        """Remove all cached results and cooldowns for a firewall."""

    def set_cooldown(self, fw_id: str, check_type: str, cooldown_seconds: float) -> None:
        """Set a cooldown expiry for a specific firewall/check-type."""

    def is_in_cooldown(self, fw_id: str, check_type: str) -> bool:
        """Return True if the cooldown for this firewall/check-type has not yet expired."""

    def clear_cooldown(self, fw_id: str, check_type: str) -> None:
        """Clear the cooldown for a firewall/check-type (called on success after failure)."""

    def to_api_response(self, fw_id: str) -> Dict[str, Any]:
        """Format a single firewall's results for API output, including age in seconds."""

    def to_bulk_api_response(self) -> Dict[str, Dict[str, Any]]:
        """Format all firewalls' results for the bulk API endpoint."""
```

### 3. HealthCheckScheduler

Location: `dcm_pfsense_apt_manager/core/health_check_scheduler.py`

Follows the daemon-thread pattern from `MonitoringEngine._monitoring_loop()` — a `threading.Event` for stop signaling, a loop that sleeps for the configured interval.

```python
class HealthCheckScheduler:
    def __init__(self, registry: FirewallRegistry, cache: HealthCheckCache,
                 get_fw_settings: Callable[[str], Settings],
                 default_interval: int = 30, default_cooldown: int = 60):
        self._registry = registry
        self._cache = cache
        self._get_fw_settings = get_fw_settings
        self._default_interval = default_interval
        self._default_cooldown = default_cooldown
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Start the background scheduler daemon thread."""

    def stop(self) -> None:
        """Signal the scheduler to stop and wait for the thread to join."""

    def is_running(self) -> bool:
        """Return True if the scheduler thread is alive."""

    def _run_loop(self) -> None:
        """Main loop: iterate firewalls, run checks, sleep for interval."""

    def _check_ssh(self, host: str, port: int) -> HealthCheckResult:
        """TCP socket connect — same logic as existing fw_check_ssh."""

    def _check_http(self, host: str) -> HealthCheckResult:
        """HTTPS-then-HTTP HEAD — same logic as existing fw_check_http."""

    def _resolve_host(self, settings: Settings) -> str:
        """Extract clean hostname from settings.pfsense_host."""
```

The scheduler reads `health_check_interval` and `health_check_ssh_cooldown` from the per-firewall settings on each cycle, so changes take effect within one cycle without restart.

### 4. Health Check Routes Blueprint

Location: `dcm_pfsense_apt_manager/web/health_check_routes.py`

```python
health_check_bp = Blueprint('health_checks', __name__)

@health_check_bp.route('/api/health-checks', methods=['GET'])
def get_all_health_checks():
    """Return cached results for all firewalls."""

@health_check_bp.route('/api/health-checks/<fw_id>', methods=['GET'])
def get_firewall_health_checks(fw_id):
    """Return cached results for a single firewall. 404 if fw_id not in registry."""
```

### 5. Settings Integration

New fields added to the existing `Settings` dataclass:

```python
# Health check settings (added to existing Settings dataclass)
health_check_interval: int = 30        # seconds, min=10, max=600
health_check_ssh_cooldown: int = 60    # seconds, min=10, max=600
```

Validation added to `SettingsManager._validate_settings()` to enforce the 10–600 range.

### 6. Existing Endpoint Updates

The existing per-firewall `fw_check_http(fw_id)` and `fw_check_ssh(fw_id)` in `fw_routes.py`, and the global `check_http_connectivity()` and `check_ssh_connectivity()` in `app.py`, are updated to read from `HealthCheckCache` instead of performing live network checks. They return the same JSON response shape so the frontend is unaffected.

### 7. App Lifecycle Integration

In `app.py`:
- On startup: instantiate `HealthCheckCache` and `HealthCheckScheduler`, call `scheduler.start()`.
- In `_graceful_shutdown()`: call `scheduler.stop()` before shutting down other components.
- Pass the `HealthCheckCache` instance to the `health_check_routes` Blueprint and to `fw_routes` via `app.config` or a module-level reference (same pattern as `engine_cache` and `task_queue`).

## Data Models

### HealthCheckResult Fields

| Field | Type | Description |
|-------|------|-------------|
| `status` | `str` | One of: `"online"`, `"offline"`, `"error"`, `"pending"` |
| `timestamp` | `float` | `time.time()` when the check completed |
| `error` | `Optional[str]` | Error detail string, present when status is `"offline"` or `"error"` |
| `extra` | `Optional[Dict]` | Additional info: `protocol`, `response_code` for HTTP; `port` for SSH |

### Cache Structure (in-memory)

```python
# HealthCheckCache._results
{
    "fw01": {
        "ssh": HealthCheckResult(status="online", timestamp=1737000000.0, error=None, extra={"port": 22}),
        "http": HealthCheckResult(status="online", timestamp=1737000000.5, error=None, extra={"protocol": "HTTPS", "response_code": 200})
    },
    "fw02": {
        "ssh": HealthCheckResult(status="offline", timestamp=1736999970.0, error="Port 22 not reachable", extra={"port": 22}),
        "http": HealthCheckResult(status="pending", timestamp=0, error=None, extra=None)
    }
}
```

### Cooldown Structure (in-memory)

```python
# HealthCheckCache._cooldowns
{
    ("fw02", "ssh"): 1737000030.0,   # cooldown expires at this timestamp
    ("fw02", "http"): 1737000030.0
}
```

### API Response Format

Single firewall (`GET /api/health-checks/<fw_id>`):

```json
{
    "fw_id": "fw01",
    "ssh": {
        "status": "online",
        "timestamp": "2025-01-16T10:00:00Z",
        "age_seconds": 15,
        "error": null,
        "port": 22
    },
    "http": {
        "status": "online",
        "timestamp": "2025-01-16T10:00:00Z",
        "age_seconds": 15,
        "error": null,
        "protocol": "HTTPS",
        "response_code": 200
    }
}
```

Bulk (`GET /api/health-checks`):

```json
{
    "firewalls": {
        "fw01": {
            "ssh": { "status": "online", "timestamp": "...", "age_seconds": 15, "error": null, "port": 22 },
            "http": { "status": "online", "timestamp": "...", "age_seconds": 15, "error": null, "protocol": "HTTPS" }
        },
        "fw02": {
            "ssh": { "status": "offline", "timestamp": "...", "age_seconds": 45, "error": "Port 22 not reachable", "port": 22 },
            "http": { "status": "pending", "timestamp": null, "age_seconds": null, "error": null }
        }
    }
}
```

### Settings Persistence (additions to existing per-firewall config.json)

```json
{
    "health_check_interval": 30,
    "health_check_ssh_cooldown": 60
}
```

### Scheduler State Machine (per firewall, per check type)

```mermaid
stateDiagram-v2
    [*] --> PENDING: app starts, no check run yet
    PENDING --> CHECKING: scheduler cycle fires
    CHECKING --> ONLINE: check succeeds
    CHECKING --> COOLDOWN: check fails
    ONLINE --> CHECKING: interval elapses
    COOLDOWN --> CHECKING: cooldown expires
    COOLDOWN --> COOLDOWN: interval elapses but cooldown active (skip)
```


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Cache store/retrieve round-trip

*For any* firewall ID, check type ("ssh" or "http"), and valid `HealthCheckResult` (with any status, timestamp, error, and extra), storing the result in the `HealthCheckCache` and then retrieving it should return an equivalent result with the same status, timestamp, error, and extra fields.

**Validates: Requirements 2.1**

### Property 2: Cooldown activation and check skipping on failure

*For any* firewall ID and check type ("ssh" or "http"), when a check fails and `set_cooldown` is called with a positive cooldown duration, `is_in_cooldown` should return `True` for that firewall/check-type combination, and the cached result should remain the failure result (unchanged) until the cooldown expires.

**Validates: Requirements 3.1, 3.3, 4.1, 4.2**

### Property 3: Cooldown reset on success

*For any* firewall ID and check type that is currently in cooldown, calling `clear_cooldown` should cause `is_in_cooldown` to return `False` for that firewall/check-type, allowing the next scheduler cycle to run the check normally.

**Validates: Requirements 3.4, 4.3**

### Property 4: Per-firewall cooldown isolation

*For any* two distinct firewall IDs and any check type, setting a cooldown on one firewall should not affect the cooldown state of the other firewall. Specifically, `is_in_cooldown(fw_a, check_type)` should be independent of any cooldown operations on `fw_b`.

**Validates: Requirements 3.5**

### Property 5: Health check settings validation

*For any* integer value outside the range [10, 600] for either `health_check_interval` or `health_check_ssh_cooldown`, the `SettingsManager` should reject the update and raise a validation error, leaving the existing settings unchanged. For any value within [10, 600], validation should pass.

**Validates: Requirements 5.2, 5.5**

### Property 6: Single-firewall API response completeness

*For any* firewall ID with cached results, the `GET /api/health-checks/<fw_id>` response should include for each check type: `status` (one of "online", "offline", "error", "pending"), `timestamp`, `age_seconds` (a non-negative number), and `error` (string or null). The response should also include the `fw_id`.

**Validates: Requirements 6.1, 6.4**

### Property 7: Bulk API returns all cached firewalls

*For any* set of N firewalls with cached results in the `HealthCheckCache`, the `GET /api/health-checks` response should contain exactly N entries in the `firewalls` object, one for each firewall ID, each with both `ssh` and `http` result objects.

**Validates: Requirements 6.2**

### Property 8: Unknown firewall returns 404

*For any* string that is not a registered firewall ID in the `FirewallRegistry`, the `GET /api/health-checks/<fw_id>` endpoint should return HTTP 404 with an error message.

**Validates: Requirements 6.6**

### Property 9: Age calculation accuracy

*For any* cached `HealthCheckResult` with a known timestamp, the `age_seconds` field in the API response should equal approximately `current_time - timestamp` (within a small tolerance for execution time), and should always be non-negative.

**Validates: Requirements 2.5**

### Property 10: Thread-safe concurrent cache access

*For any* N threads concurrently writing results to the `HealthCheckCache` (for different firewall/check-type combinations) and M threads concurrently reading, no read should return a partially-updated or corrupted result, and after all writes complete, every written result should be retrievable.

**Validates: Requirements 2.2, 2.4**

### Property 11: Host resolution strips protocol prefix and port suffix

*For any* `pfsense_host` string that may include `https://`, `http://`, or a trailing port like `:8443`, the host resolver should strip the protocol prefix and port suffix, returning only the bare hostname or IP address. For any host string without these prefixes/suffixes, it should be returned unchanged.

**Validates: Requirements 9.3**

### Property 12: Removed firewall cache cleanup

*For any* firewall ID that has cached results and cooldown state, calling `remove(fw_id)` on the cache should cause `get(fw_id)` to return `None` and `is_in_cooldown(fw_id, check_type)` to return `False` for all check types.

**Validates: Requirements 1.3**

## Error Handling

### Network Check Errors

| Error Scenario | Handling |
|---|---|
| SSH TCP connect times out (>5s) | Record `HealthCheckResult(status="offline", error="Connection timed out")`, set cooldown |
| SSH TCP connect refused | Record `HealthCheckResult(status="offline", error="Port N not reachable")`, set cooldown |
| HTTP HEAD request times out | Record `HealthCheckResult(status="offline", error="Could not connect via HTTP/HTTPS")`, set cooldown |
| HTTP SSL error | Fall back to plain HTTP; if that also fails, record offline with cooldown |
| Unexpected exception during check | Record `HealthCheckResult(status="error", error=str(e))`, set cooldown |

### Settings Errors

| Error Scenario | Handling |
|---|---|
| `health_check_interval` outside [10, 600] | `SettingsValidationError` raised, setting not saved |
| `health_check_ssh_cooldown` outside [10, 600] | `SettingsValidationError` raised, setting not saved |
| Per-firewall config file missing or corrupt | Scheduler logs warning, skips that firewall for this cycle, retries next cycle |

### Scheduler Lifecycle Errors

| Error Scenario | Handling |
|---|---|
| Exception in scheduler loop iteration | Catch at loop level, log error, continue to next firewall (don't crash the thread) |
| `FirewallRegistry.list_firewalls()` fails | Log error, sleep for interval, retry next cycle |
| `SettingsManager.load_settings()` fails for a firewall | Log warning, skip that firewall's checks for this cycle |
| `stop()` called but thread doesn't join within 10s | Log warning, return anyway (daemon thread will be killed on process exit) |

### API Errors

| Error Scenario | Handling |
|---|---|
| Unknown firewall ID | Return HTTP 404 `{"success": false, "error": "Firewall not found"}` |
| Cache empty (scheduler hasn't run yet) | Return `"pending"` status for all checks |

## Testing Strategy

### Testing Framework

- **Unit/Integration tests**: `pytest`
- **Property-based tests**: `hypothesis` (Python's standard PBT library)
- **Concurrency tests**: `hypothesis` with `threading` for concurrent property verification

### Property-Based Testing Configuration

- Each property test runs a minimum of 100 iterations (`@settings(max_examples=100)`)
- Each test is tagged with a comment referencing the design property:
  ```python
  # Feature: background-health-checks, Property 1: Cache store/retrieve round-trip
  ```
- Each correctness property is implemented by a single `@given(...)` test function
- Generators produce random `HealthCheckResult` instances, firewall IDs, check types, cooldown durations, and settings values

### Test Organization

```
tests/
├── test_health_check_cache.py          # Properties 1, 2, 3, 4, 9, 10, 12
├── test_health_check_scheduler.py      # Properties 2, 11 (integration-level)
├── test_health_check_settings.py       # Property 5
├── test_health_check_routes.py         # Properties 6, 7, 8
```

### Unit Tests (specific examples and edge cases)

Unit tests complement property tests by covering:
- Cache `get()` returns `None` for a firewall with no cached results (edge case for 6.3)
- Cooldown expiry at exact boundary (cooldown_seconds = 0)
- Scheduler `start()` / `stop()` lifecycle (1.4, 1.5)
- Scheduler skips firewall when settings file is missing
- Existing `fw_check_http` / `fw_check_ssh` endpoints return cached data (6.5)
- Default settings values: `health_check_interval=30`, `health_check_ssh_cooldown=60` (5.1, 5.4)
- API returns "pending" when cache is empty for a registered firewall (6.3)
- Dynamic interval change takes effect on next cycle (5.3)

### Property Tests (universal properties)

Property tests use `hypothesis` strategies to generate:
- Random `HealthCheckResult` instances with valid status/timestamp/error combinations
- Random firewall IDs (alphanumeric strings)
- Random check types ("ssh", "http")
- Random cooldown durations within and outside valid ranges
- Random `health_check_interval` and `health_check_ssh_cooldown` values within and outside [10, 600]
- Random host strings with various protocol prefixes and port suffixes
- Random concurrent access patterns (multiple reader/writer threads)

Each property test directly implements one of the 12 correctness properties defined above, using the tag format:
```python
# Feature: background-health-checks, Property N: <property title>
```
