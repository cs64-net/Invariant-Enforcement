# Implementation Plan: Central Activity Log

## Overview

Implement a Central Activity Log feature that aggregates per-firewall NDJSON log entries into a single searchable, filterable, paginated view on the main dashboard. The implementation follows the existing Task Queue tab pattern: a `LogAggregator` service class for backend logic, a new Flask Blueprint for API endpoints, and a new tab in `firewalls.html` for the frontend. All filtering, sorting, and pagination is server-side.

## Tasks

- [x] 1. Implement LogAggregator core class
  - [x] 1.1 Create `dcm_pfsense_apt_manager/core/log_aggregator.py` with the `LogAggregator` class
    - Constructor accepts a `FirewallRegistry` instance
    - Implement `_read_firewall_logs(fw_id, fw_name, event_type, severity, search)` that reads a single firewall's NDJSON log file line-by-line, parses each line with `json.loads`, injects `firewall_id` and `firewall_name`, applies filters during read, and returns a list of dicts. Skip missing/unreadable files (return empty list, log warning). Skip malformed NDJSON lines (log warning, continue).
    - Implement `get_logs(firewall_id, event_type, severity, search, page, per_page)` that iterates `registry.list_firewalls()`, calls `_read_firewall_logs` for each (or just the filtered one), merges results, sorts by timestamp descending, applies pagination via slicing, and returns `{"entries", "total", "page", "per_page", "pages", "count"}`.
    - Implement `get_stats()` that reads all firewall logs unfiltered and returns counts per event_type (`change_detected`, `enforcement`, `error`, `baseline_update`) plus `total`.
    - Use `math.ceil` for pages calculation. Clamp page/per_page to valid ranges.
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 3.2, 4.2, 4.3, 5.2, 6.2, 6.3, 7.1, 7.2, 10.2, 11.1, 11.2_

  - [x] 1.2 Write property test: Aggregation completeness (Property 1)
    - **Property 1: Aggregation completeness**
    - Use Hypothesis to generate random firewalls with NDJSON log files in a temp directory, create a `FirewallRegistry` pointing at that directory, instantiate `LogAggregator`, call `get_logs()` with no filters and `per_page` large enough to cover all entries, and assert the set of distinct `firewall_id` values in the result equals the set of firewall IDs that have non-empty parseable log files.
    - **Validates: Requirements 1.2, 2.1**

  - [x] 1.3 Write property test: Firewall context enrichment (Property 2)
    - **Property 2: Firewall context enrichment**
    - For each entry returned by `get_logs()`, assert `firewall_id` matches a registered firewall's ID and `firewall_name` matches that firewall's display name.
    - **Validates: Requirements 2.2**

  - [x] 1.4 Write property test: Timestamp descending sort order (Property 3)
    - **Property 3: Timestamp descending sort order**
    - For every consecutive pair `(entries[i], entries[i+1])` in the result, assert `entries[i]["timestamp"] >= entries[i+1]["timestamp"]`.
    - **Validates: Requirements 2.3**

  - [x] 1.5 Write property test: Filter correctness (Property 4)
    - **Property 4: Filter correctness**
    - Generate random filter combinations (firewall_id, event_type, severity — each optional). Assert every entry in the result matches all active filters.
    - **Validates: Requirements 3.2, 4.2, 4.3, 5.2**

  - [x] 1.6 Write property test: Text search correctness (Property 5)
    - **Property 5: Text search correctness**
    - Generate random search strings (including empty). Assert every returned entry's JSON-serialized `details` field contains the search string as a case-insensitive substring. When search is empty/None, all entries pass.
    - **Validates: Requirements 6.2, 6.3**

  - [x] 1.7 Write property test: Pagination metadata consistency (Property 6)
    - **Property 6: Pagination metadata consistency**
    - Generate random total counts and page/per_page values. Assert `pages == ceil(total / per_page)`, `count == len(entries)`, `count <= per_page`, and `total` equals the full unfiltered+filtered count.
    - **Validates: Requirements 7.2**

  - [x] 1.8 Write property test: Stats counts accuracy (Property 7)
    - **Property 7: Stats counts accuracy**
    - Generate firewalls with known log entries. Assert `get_stats()` returns counts per event_type matching the actual number of parseable entries, and `total` equals the sum of all counts.
    - **Validates: Requirements 10.2**

- [x] 2. Checkpoint - Ensure LogAggregator tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 3. Implement Activity Log API Blueprint
  - [x] 3.1 Create `dcm_pfsense_apt_manager/web/activity_log_routes.py` with the `activity_log_bp` Blueprint
    - Follow the exact same pattern as `task_routes.py`: `before_request` hook calling `require_auth` with the same HTTP Basic Auth logic, JSON responses, access to `firewall_registry` via import from `app.py`.
    - Implement `GET /api/activity-logs` endpoint: parse query params (`page`, `per_page`, `firewall_id`, `event_type`, `severity`, `search`), validate `event_type` against allowed values (return 400 if invalid), validate `severity` against allowed values (return 400 if invalid), clamp `page` to min 1 and `per_page` to [1, 200], instantiate `LogAggregator(firewall_registry)`, call `get_logs()`, return JSON response.
    - Implement `GET /api/activity-logs/stats` endpoint: instantiate `LogAggregator(firewall_registry)`, call `get_stats()`, return JSON response.
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 3.2, 4.2, 5.2, 6.2, 7.1, 7.2, 10.2, 11.1_

  - [x] 3.2 Register the Blueprint in `dcm_pfsense_apt_manager/web/app.py`
    - Add `from dcm_pfsense_apt_manager.web.activity_log_routes import activity_log_bp` alongside the existing Blueprint imports
    - Add `app.register_blueprint(activity_log_bp)` alongside the existing registrations
    - _Requirements: 1.1_

  - [x] 3.3 Write unit tests for API endpoints in `tests/test_activity_log_routes.py`
    - Test `GET /api/activity-logs` returns 200 with correct JSON structure (entries, total, page, per_page, pages, count)
    - Test `GET /api/activity-logs/stats` returns 200 with correct JSON structure (change_detected, enforcement, error, baseline_update, total)
    - Test unauthenticated requests return 401
    - Test invalid `event_type` param returns 400
    - Test invalid `severity` param returns 400
    - Test empty state (no firewalls) returns empty result set
    - Test pagination params are clamped correctly
    - Use Flask test client with `AUTH_HEADER` pattern from `conftest.py`
    - _Requirements: 2.1, 2.5, 4.2, 5.2, 7.2, 10.2_

- [x] 4. Checkpoint - Ensure API tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 5. Implement Activity Log frontend tab in `firewalls.html`
  - [x] 5.1 Add the Activity Log tab button and tab pane to `dcm_pfsense_apt_manager/web/templates/firewalls.html`
    - Add a new `<button>` in the `<ul class="nav nav-tabs">` between Task Queue and Settings with `bi-journal-text` icon and "Activity Log" label
    - Add a new `<div class="tab-pane" id="activity-log">` inside the `tab-content` container
    - Include stat cards row: 4 cards for Changes Detected, Enforcement, Errors, Baseline Updates (same Bootstrap dark theme layout as Task Queue stat cards)
    - Include filter bar row: Firewall dropdown (searchable via datalist or JS-filtered options with "All Firewalls" default), Event Type select (All Types, change_detected, enforcement, error, baseline_update), Severity select (All Severities, info, warning, critical), Text search input
    - Include per-page selector (25, 50, 100, 200) and pagination info text ("Showing X of Y entries (page N/M)")
    - Include log table with columns: Event Type (icon + colored badge), Firewall (display name), Severity (colored badge), Timestamp (human-readable locale format), Summary
    - Include empty-state message when no entries exist
    - Include pagination nav (same `renderPagination` pattern as Task Queue)
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 3.1, 3.3, 3.4, 4.1, 5.1, 7.3, 7.4, 7.5, 9.1, 9.2, 9.3, 9.4, 9.5, 10.1_

  - [x] 5.2 Add Activity Log JavaScript to `firewalls.html`
    - Implement `refreshActivityLogs()` function that fetches `GET /api/activity-logs` with current filter/pagination params and updates the table, pagination controls, and pagination info text
    - Implement `refreshActivityStats()` function that fetches `GET /api/activity-logs/stats` and updates stat cards
    - Add `shown.bs.tab` event listener on the Activity Log tab to start a 3-second auto-refresh interval (calling both `refreshActivityLogs` and `refreshActivityStats`)
    - Add `hidden.bs.tab` event listener to stop the auto-refresh interval
    - Add change listeners on all filter controls and per-page selector to reset to page 1 and re-fetch
    - Display auto-refresh indicator showing the refresh interval
    - Render event type icons and colored badges per the design (bi-exclamation-triangle/warning for drift, bi-check-circle/success for no changes, bi-shield-check/info for enforcement, bi-x-circle/danger for errors, bi-camera/primary for baseline updates)
    - Render severity badges (bg-info, bg-warning text-dark, bg-danger)
    - Format timestamps using `toLocaleString()` consistent with Task Queue tab
    - _Requirements: 1.2, 1.3, 3.2, 4.2, 5.2, 6.2, 7.4, 7.5, 8.1, 8.2, 8.3, 8.4, 9.2, 9.3, 9.4, 9.5, 10.1_

- [x] 6. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Property tests validate universal correctness properties from the design document
- The LogAggregator is tested independently of Flask context; API tests use the Flask test client
- All code follows existing patterns from `task_routes.py`, `test_task_routes.py`, and `conftest.py`
- Test command: `python -m pytest tests/ -x -q --ignore=tests/test_settings_credential_bugfix.py`
