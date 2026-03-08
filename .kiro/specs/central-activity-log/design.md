# Design Document: Central Activity Log

## Overview

The Central Activity Log adds a new "Activity Log" tab to the main dashboard (`firewalls.html`) that aggregates per-firewall NDJSON log entries into a single, enterprise-ready view. This is a read-only, purely additive feature — it reads from existing per-firewall `changes.log` files without modifying the `ChangeLogger` write path or any existing per-firewall pages.

The feature follows the established Task Queue tab pattern: stat cards at the top, a filter bar, a paginated table, and auto-refresh while the tab is active. A new `activity_log_routes.py` Blueprint provides the server-side API for aggregation, filtering, pagination, and stats. All heavy lifting (filtering, sorting, pagination) happens server-side to scale to 100+ firewalls with 10K+ entries each.

```mermaid
graph TD
    subgraph Browser
        TAB[Activity Log Tab]
        TAB -->|GET /api/activity-logs| API
        TAB -->|GET /api/activity-logs/stats| STATS
    end

    subgraph Flask Backend
        API[activity_log_routes.py]
        STATS[stats endpoint]
        API --> AGG[LogAggregator]
        STATS --> AGG
    end

    subgraph Data Layer
        AGG -->|list_firewalls| REG[FirewallRegistry]
        AGG -->|get_log_file per fw| FS[NDJSON Files]
        REG --> FS
    end
```

## Architecture

### Backend

A new `activity_log_routes.py` Blueprint (`activity_log_bp`) is registered in `app.py` alongside the existing blueprints. It follows the exact same patterns as `task_routes.py`:

- `before_request` hook for HTTP Basic Auth (same `require_auth` pattern)
- JSON API responses with pagination metadata
- Access to `firewall_registry` via module-level import from `app.py`

A `LogAggregator` service class encapsulates the core aggregation logic, keeping the route handlers thin. This class:

1. Iterates over `firewall_registry.list_firewalls()` to discover all firewalls
2. For each firewall, reads its NDJSON log file line-by-line via `firewall_registry.get_log_file(fw_id)`
3. Applies server-side filters (firewall_id, event_type, severity, text search) during the read pass
4. Sorts the merged results by timestamp descending
5. Applies pagination (page/per_page slicing)

```mermaid
sequenceDiagram
    participant Client
    participant Blueprint as activity_log_routes
    participant Aggregator as LogAggregator
    participant Registry as FirewallRegistry
    participant FS as NDJSON Files

    Client->>Blueprint: GET /api/activity-logs?page=1&per_page=50&event_type=error
    Blueprint->>Aggregator: get_logs(filters, page, per_page)
    Aggregator->>Registry: list_firewalls()
    Registry-->>Aggregator: [fw1, fw2, ..., fwN]
    loop Each firewall
        Aggregator->>Registry: get_log_file(fw_id)
        Registry-->>Aggregator: Path
        Aggregator->>FS: read + filter lines
        FS-->>Aggregator: matching entries
    end
    Aggregator->>Aggregator: merge, sort desc, paginate
    Aggregator-->>Blueprint: (entries, total, pages)
    Blueprint-->>Client: JSON response
```

### Frontend

The Activity Log tab is added to `firewalls.html` as a new `<div class="tab-pane">` inside the existing `tab-content` container. It reuses the same Bootstrap dark theme, stat card layout, filter bar, per-page selector, table, pagination nav, and auto-refresh JavaScript pattern from the Task Queue tab.

The tab button is inserted into the `<ul class="nav nav-tabs">` between Task Queue and Settings. JavaScript handles:
- `shown.bs.tab` / `hidden.bs.tab` events to start/stop a 3-second auto-refresh interval
- Filter/per-page change listeners that reset to page 1 and re-fetch
- Stat card updates from the `/api/activity-logs/stats` endpoint

### Key Design Decisions

1. **LogAggregator as a separate class** — Keeps route handlers thin and makes the aggregation logic independently testable without Flask context.
2. **Filter-during-read** — Each NDJSON line is parsed and filtered immediately, so non-matching entries are discarded before accumulating in memory. This is critical for 100+ firewalls × 10K+ entries.
3. **No caching layer** — The auto-refresh interval is 3 seconds, and NDJSON files are append-only. Reading from disk on each request is simple and correct. Caching can be added later if profiling shows a need.
4. **Stats endpoint returns unfiltered totals** — Per Requirement 10.3, stat cards always show the global picture regardless of active filters.
5. **Searchable firewall dropdown** — For 100+ firewalls, a plain `<select>` is insufficient. The frontend uses a text-filterable dropdown (Bootstrap `datalist` or a simple JS filter on the options list) to keep it usable at scale.

## Components and Interfaces

### LogAggregator (new class in `activity_log_routes.py`)

```python
class LogAggregator:
    """Aggregates and queries log entries across all registered firewalls."""

    def __init__(self, firewall_registry: FirewallRegistry):
        self.registry = firewall_registry

    def get_logs(
        self,
        firewall_id: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
        page: int = 1,
        per_page: int = 50,
    ) -> dict:
        """
        Aggregate, filter, sort, and paginate log entries.

        Returns:
            {
                "entries": [AggregatedLogEntry, ...],
                "total": int,
                "page": int,
                "per_page": int,
                "pages": int,
                "count": int,
            }
        """

    def get_stats(self) -> dict:
        """
        Return unfiltered event-type counts across all firewalls.

        Returns:
            {
                "change_detected": int,
                "enforcement": int,
                "error": int,
                "baseline_update": int,
                "total": int,
            }
        """

    def _read_firewall_logs(
        self,
        fw_id: str,
        fw_name: str,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[dict]:
        """
        Read and filter a single firewall's NDJSON log file.
        Skips malformed lines and missing/unreadable files gracefully.
        """
```

### API Endpoints (activity_log_routes.py Blueprint)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/activity-logs` | List logs with filters and pagination |
| GET | `/api/activity-logs/stats` | Unfiltered event-type counts |

#### GET /api/activity-logs

Query parameters:
- `page` (int, default 1)
- `per_page` (int, default 50, max 200, options: 25/50/100/200)
- `firewall_id` (string, optional)
- `event_type` (string, optional: `change_detected`, `enforcement`, `error`, `baseline_update`)
- `severity` (string, optional: `info`, `warning`, `critical`)
- `search` (string, optional, case-insensitive substring match on details)

Response:
```json
{
  "entries": [
    {
      "timestamp": "2024-01-15T10:30:00",
      "event_type": "change_detected",
      "details": { ... },
      "severity": "warning",
      "firewall_id": "abc123",
      "firewall_name": "Office Firewall"
    }
  ],
  "total": 1234,
  "page": 1,
  "per_page": 50,
  "pages": 25,
  "count": 50
}
```

#### GET /api/activity-logs/stats

Response:
```json
{
  "change_detected": 450,
  "enforcement": 120,
  "error": 30,
  "baseline_update": 80,
  "total": 680
}
```

### Frontend Components (in firewalls.html)

1. **Tab button** — `<button>` in the nav tabs with `bi-journal-text` icon and "Activity Log" label
2. **Stat cards row** — 4 cards: Changes Detected, Enforcement, Errors, Baseline Updates (matching Task Queue layout)
3. **Filter bar** — Row with: Firewall dropdown (searchable), Event Type select, Severity select, Text search input, Auto-refresh label
4. **Per-page selector** — Select with 25/50/100/200 options, pagination info text
5. **Log table** — Columns: Event Type (icon + badge), Firewall, Severity (colored badge), Timestamp, Summary
6. **Pagination nav** — Same `renderPagination` pattern as Task Queue
7. **JavaScript** — `refreshActivityLogs()` function, auto-refresh timer on tab shown/hidden, filter change listeners

## Data Models

### AggregatedLogEntry (returned by API)

An extension of the existing `LogEntry` with firewall context added:

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string (ISO 8601) | When the event occurred |
| `event_type` | string | One of: `change_detected`, `enforcement`, `error`, `baseline_update` |
| `details` | object | Event-specific details (varies by event_type) |
| `severity` | string | One of: `info`, `warning`, `critical` |
| `firewall_id` | string | ID of the source firewall |
| `firewall_name` | string | Display name of the source firewall |

This is a plain dict — no new dataclass is needed. The `LogAggregator._read_firewall_logs` method reads each NDJSON line, parses it via `json.loads`, and injects `firewall_id` and `firewall_name` before returning.

### Existing Models (unchanged)

- **LogEntry** (`change_logger.py`) — `timestamp`, `event_type`, `details`, `severity`. Read-only access via NDJSON parsing.
- **FirewallProfile** (`firewall_registry.py`) — `id`, `name`, `host`, `added_at`, `last_seen`, `notes`. Used to enumerate firewalls and get display names.

### Event Type Icons and Severity Badges (frontend rendering)

Event type rendering follows the existing `dashboard.html` / `logs.html` patterns:

| Event Type | Icon | Color |
|------------|------|-------|
| `change_detected` (with drift) | `bi-exclamation-triangle` | warning (yellow) |
| `change_detected` (no changes) | `bi-check-circle` | success (green) |
| `enforcement` | `bi-shield-check` | info (cyan) |
| `error` | `bi-x-circle` | danger (red) |
| `baseline_update` | `bi-camera` | primary (blue) |

Severity badges:

| Severity | Badge class |
|----------|-------------|
| `info` | `bg-info` |
| `warning` | `bg-warning text-dark` |
| `critical` | `bg-danger` |


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Aggregation completeness

*For any* set of registered firewalls, each with a non-empty NDJSON log file, the aggregated result from `get_logs()` (with no filters, unpaginated) must contain at least one entry from every firewall that has log entries. Equivalently, the set of distinct `firewall_id` values in the result must equal the set of firewall IDs that have non-empty, parseable log files.

**Validates: Requirements 1.2, 2.1**

### Property 2: Firewall context enrichment

*For any* aggregated log entry returned by the API, the entry must contain a `firewall_id` field matching a registered firewall's ID and a `firewall_name` field matching that firewall's display name.

**Validates: Requirements 2.2**

### Property 3: Timestamp descending sort order

*For any* list of aggregated log entries returned by `get_logs()`, for every consecutive pair of entries `(entries[i], entries[i+1])`, the timestamp of `entries[i]` must be greater than or equal to the timestamp of `entries[i+1]`.

**Validates: Requirements 2.3**

### Property 4: Filter correctness

*For any* combination of optional filters (firewall_id, event_type, severity), every entry in the result of `get_logs()` must match all active filters. Specifically: if `firewall_id` is set, every entry's `firewall_id` must equal it; if `event_type` is set, every entry's `event_type` must equal it; if `severity` is set, every entry's `severity` must equal it. When a filter is not set (None), it imposes no restriction on that field.

**Validates: Requirements 3.2, 4.2, 4.3, 5.2**

### Property 5: Text search correctness

*For any* search string (including empty), every entry returned by `get_logs()` must have a JSON-serialized `details` field that contains the search string as a case-insensitive substring. When the search string is empty or None, all entries pass (no filtering applied).

**Validates: Requirements 6.2, 6.3**

### Property 6: Pagination metadata consistency

*For any* total count of matching entries and any valid `page`/`per_page` parameters, the returned pagination metadata must satisfy: `pages == ceil(total / per_page)`, `count == len(entries)`, `count <= per_page`, `page` is within `[1, pages]` (or page=1 when total=0), and `total` equals the number of entries that would be returned without pagination.

**Validates: Requirements 7.2**

### Property 7: Stats counts accuracy

*For any* set of registered firewalls with log entries, the stats endpoint must return counts per event_type that equal the actual number of parseable log entries of each type across all firewalls. The `total` field must equal the sum of all event_type counts.

**Validates: Requirements 10.2**

## Error Handling

| Scenario | Behavior |
|----------|----------|
| Firewall log file missing | `_read_firewall_logs` returns empty list for that firewall, logs a warning. Other firewalls unaffected. (Req 2.4) |
| Firewall log file unreadable (permissions) | Same as missing — catch `OSError`, return empty list, log warning. |
| Malformed NDJSON line | Skip the line, log a warning (same pattern as existing `ChangeLogger.get_logs`). Continue parsing remaining lines. |
| Invalid `event_type` query param | Return 400 with `{"error": "Invalid event_type: <value>"}` |
| Invalid `severity` query param | Return 400 with `{"error": "Invalid severity: <value>"}` |
| `page` < 1 or non-integer | Clamp to 1 (same pattern as `task_routes.py`) |
| `per_page` < 1 or > 200 | Clamp to range [1, 200] (same pattern as `task_routes.py`) |
| No firewalls registered | Return `{"entries": [], "total": 0, "page": 1, "per_page": 50, "pages": 0, "count": 0}` (Req 2.5) |
| Auth failure | 401 with `WWW-Authenticate` header (same `require_auth` pattern as `task_routes.py`) |

## Testing Strategy

### Property-Based Tests (using Hypothesis)

Each correctness property is implemented as a single Hypothesis property-based test with a minimum of 100 examples. Tests target the `LogAggregator` class directly (no Flask context needed) using temporary directories with generated NDJSON files.

Generators:
- **Firewall generator**: Random `FirewallProfile` instances with unique IDs and names
- **Log entry generator**: Random `LogEntry` dicts with valid event_types, severities, timestamps, and details
- **NDJSON file generator**: Writes a list of log entry dicts as NDJSON to a temp file
- **Filter generator**: Random combinations of firewall_id (from generated set or None), event_type (from valid set or None), severity (from valid set or None), search string (substring of a generated detail or None)

Each test is tagged with a comment referencing its design property:
```
# Feature: central-activity-log, Property 1: Aggregation completeness
# Feature: central-activity-log, Property 2: Firewall context enrichment
# Feature: central-activity-log, Property 3: Timestamp descending sort order
# Feature: central-activity-log, Property 4: Filter correctness
# Feature: central-activity-log, Property 5: Text search correctness
# Feature: central-activity-log, Property 6: Pagination metadata consistency
# Feature: central-activity-log, Property 7: Stats counts accuracy
```

### Unit Tests (using pytest)

Unit tests cover specific examples, edge cases, and integration points:

- **Empty state**: No firewalls registered → empty result, zero stats
- **Missing log file**: One firewall has no `changes.log` → skipped, others returned
- **Malformed NDJSON**: File with corrupt lines → corrupt lines skipped, valid lines returned
- **Single firewall**: One firewall with known entries → exact expected output
- **API endpoint integration**: Flask test client hits `/api/activity-logs` and `/api/activity-logs/stats` with auth, verifies response structure and status codes
- **Auth required**: Unauthenticated requests return 401
- **Invalid filter params**: Bad event_type/severity returns 400
- **Pagination edge cases**: Page beyond last page, per_page=1, per_page=200
