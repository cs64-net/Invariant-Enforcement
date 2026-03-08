# Requirements Document

## Introduction

The Central Activity Log consolidates per-firewall scan, enforcement, change-detection, and baseline events into a single enterprise-ready view on the main dashboard (firewalls.html). Currently, each firewall stores its own NDJSON log at `<data_dir>/firewalls/<fw_id>/changes.log`, and users must navigate to individual firewall pages to review activity. This feature adds a new "Activity Log" tab to the main dashboard that aggregates all firewall logs into one searchable, filterable, paginated view with near real-time updates. The Activity Log shows outcomes and audit events (drift detected, enforcement applied, errors, baselines captured), clearly distinct from the Task Queue which shows operational work items (pending/in-progress/completed/failed tasks).

## Glossary

- **Activity_Log_Tab**: The new tab on the main dashboard (firewalls.html) that displays aggregated log entries from all firewalls.
- **Log_Entry**: A single audit record containing timestamp, event_type, details, and severity, stored in NDJSON format per firewall.
- **Activity_Log_API**: The backend REST endpoint that aggregates, filters, paginates, and returns log entries from all registered firewalls.
- **Firewall_Registry**: The component that manages all registered firewalls and provides access to their data directories and log file paths.
- **Change_Logger**: The component that reads and writes NDJSON log entries for a single firewall.
- **Event_Type**: One of four log categories: `change_detected`, `enforcement`, `error`, `baseline_update`.
- **Severity**: The urgency level of a log entry: `info`, `warning`, or `critical`.
- **NDJSON**: Newline-delimited JSON format used for append-only log storage.
- **Dashboard**: The main firewalls.html page containing the Firewalls, Task Queue, Settings, and Activity Log tabs.

## Requirements

### Requirement 1: Activity Log Tab on Dashboard

**User Story:** As an administrator, I want a dedicated Activity Log tab on the main dashboard, so that I can view all firewall audit events without navigating to individual firewall pages.

#### Acceptance Criteria

1. THE Dashboard SHALL display an "Activity Log" tab alongside the existing Firewalls, Task Queue, and Settings tabs.
2. WHEN the Activity Log tab is selected, THE Activity_Log_Tab SHALL display aggregated Log_Entry records from all registered firewalls.
3. THE Activity_Log_Tab SHALL use the same Bootstrap dark theme and visual patterns as the existing Task Queue tab.
4. WHEN no Log_Entry records exist across any firewall, THE Activity_Log_Tab SHALL display an empty-state message indicating no activity has been recorded.

### Requirement 2: Central Log Aggregation API

**User Story:** As an administrator, I want a backend API that aggregates logs from all firewalls, so that the Activity Log tab can fetch consolidated data efficiently.

#### Acceptance Criteria

1. THE Activity_Log_API SHALL read Log_Entry records from all registered firewalls by iterating over Firewall_Registry entries and reading each firewall's NDJSON log file.
2. THE Activity_Log_API SHALL include the firewall ID and firewall display name in each returned Log_Entry record.
3. THE Activity_Log_API SHALL return Log_Entry records sorted by timestamp in descending order (newest first).
4. IF a firewall's log file is missing or unreadable, THEN THE Activity_Log_API SHALL skip that firewall and continue aggregating logs from remaining firewalls.
5. IF no firewalls are registered, THEN THE Activity_Log_API SHALL return an empty result set with zero total count.

### Requirement 3: Firewall Filter

**User Story:** As an administrator managing 100+ firewalls, I want to filter the Activity Log by specific firewall, so that I can focus on events from a particular device.

#### Acceptance Criteria

1. THE Activity_Log_Tab SHALL provide a firewall filter dropdown populated with all registered firewalls (display name and ID).
2. WHEN a firewall is selected in the filter, THE Activity_Log_Tab SHALL display only Log_Entry records from that firewall.
3. THE Activity_Log_Tab SHALL provide an "All Firewalls" option that displays logs from every firewall.
4. THE firewall filter dropdown SHALL support selection from 100 or more firewalls without degraded usability (using a searchable select or similar scalable control).

### Requirement 4: Event Type Filter

**User Story:** As an administrator, I want to filter the Activity Log by event type, so that I can isolate specific categories of events such as drift detections or errors.

#### Acceptance Criteria

1. THE Activity_Log_Tab SHALL provide an event type filter with options: All Types, change_detected, enforcement, error, baseline_update.
2. WHEN an Event_Type is selected in the filter, THE Activity_Log_API SHALL return only Log_Entry records matching that Event_Type.
3. WHEN "All Types" is selected, THE Activity_Log_API SHALL return Log_Entry records of every Event_Type.

### Requirement 5: Severity Filter

**User Story:** As an administrator, I want to filter the Activity Log by severity level, so that I can quickly find critical or warning events across all firewalls.

#### Acceptance Criteria

1. THE Activity_Log_Tab SHALL provide a severity filter with options: All Severities, info, warning, critical.
2. WHEN a Severity is selected in the filter, THE Activity_Log_API SHALL return only Log_Entry records matching that Severity.

### Requirement 6: Text Search

**User Story:** As an administrator, I want to search the Activity Log by keyword, so that I can find specific events by content such as component names, error messages, or baseline labels.

#### Acceptance Criteria

1. THE Activity_Log_Tab SHALL provide a text search input field.
2. WHEN a search query is submitted, THE Activity_Log_API SHALL return only Log_Entry records whose details field contains the search query (case-insensitive substring match).
3. WHEN the search field is empty, THE Activity_Log_API SHALL not apply any text filter.

### Requirement 7: Pagination

**User Story:** As an administrator with hundreds of firewalls generating thousands of log entries, I want paginated results, so that the Activity Log remains responsive at enterprise scale.

#### Acceptance Criteria

1. THE Activity_Log_API SHALL accept page number and per-page parameters.
2. THE Activity_Log_API SHALL return the current page number, total number of pages, total number of matching entries, and the count of entries on the current page.
3. THE Activity_Log_Tab SHALL provide a per-page selector with options: 25, 50, 100, 200.
4. THE Activity_Log_Tab SHALL display pagination controls consistent with the Task Queue tab pagination.
5. THE Activity_Log_Tab SHALL display a pagination info summary (e.g., "Showing 50 of 1234 entries (page 1/25)").

### Requirement 8: Near Real-Time Updates

**User Story:** As an administrator, I want the Activity Log to show new events shortly after they occur, so that I can monitor firewall activity in near real-time.

#### Acceptance Criteria

1. WHILE the Activity Log tab is active, THE Activity_Log_Tab SHALL auto-refresh log data on a periodic interval.
2. WHEN the Activity Log tab becomes inactive (user switches to another tab), THE Activity_Log_Tab SHALL stop auto-refreshing.
3. WHEN the Activity Log tab becomes active again, THE Activity_Log_Tab SHALL resume auto-refreshing.
4. THE Activity_Log_Tab SHALL display an auto-refresh indicator showing the refresh interval.

### Requirement 9: Log Entry Display

**User Story:** As an administrator, I want each log entry to show relevant details at a glance, so that I can quickly assess what happened, where, and when.

#### Acceptance Criteria

1. THE Activity_Log_Tab SHALL display each Log_Entry as a row in a table with columns: Event Type, Firewall, Severity, Timestamp, and Summary.
2. THE Activity_Log_Tab SHALL display an icon and colored badge for each Event_Type consistent with the existing per-firewall log display (warning icon for drift, check icon for no changes, shield icon for enforcement, x-circle icon for errors, camera icon for baseline updates).
3. THE Activity_Log_Tab SHALL display a colored badge for each Severity level (info, warning, critical).
4. THE Activity_Log_Tab SHALL display the firewall display name for each Log_Entry.
5. THE Activity_Log_Tab SHALL format timestamps in a human-readable locale format consistent with the Task Queue tab.

### Requirement 10: Summary Stat Cards

**User Story:** As an administrator, I want summary statistics at the top of the Activity Log, so that I can see an at-a-glance overview of recent activity across all firewalls.

#### Acceptance Criteria

1. THE Activity_Log_Tab SHALL display stat cards showing counts of Log_Entry records by Event_Type: change_detected (with drift), enforcement, error, and baseline_update.
2. THE Activity_Log_API SHALL provide a stats endpoint that returns counts per Event_Type across all firewalls.
3. WHEN filters are applied, THE stat cards SHALL reflect the unfiltered totals so the user retains overall context.

### Requirement 11: Enterprise Performance

**User Story:** As an administrator of a large deployment, I want the Activity Log to remain responsive with hundreds of firewalls, so that the feature scales to enterprise environments.

#### Acceptance Criteria

1. THE Activity_Log_API SHALL apply pagination, filtering, and search server-side before returning results to the client.
2. THE Activity_Log_API SHALL read log files efficiently, avoiding loading all log entries into memory when only a filtered/paginated subset is needed.
3. IF a single firewall's log file exceeds 10,000 entries, THEN THE Activity_Log_API SHALL still return paginated results within a reasonable response time.
