# Requirements Document

## Introduction

The application currently performs SSH and HTTP health checks against pfSense firewalls on page load (individual firewall dashboard) and via a 20-second `setInterval` in the browser. Each browser tab independently fires its own check requests, meaning 10 users viewing the same firewall produce 10 separate check requests. This feature replaces the per-client polling model with a server-side background health check scheduler that runs checks on a configurable timer, caches results for all users, and applies cooldown/back-off logic to avoid overwhelming the firewall — especially for SSH.

## Glossary

- **Health_Check_Scheduler**: The server-side background component that periodically runs SSH and HTTP health checks for each registered firewall on a configurable timer.
- **Health_Check_Cache**: A thread-safe, in-memory store that holds the most recent health check results (SSH and HTTP) per firewall, shared across all user sessions.
- **SSH_Check**: A connectivity check that opens a TCP socket to the firewall's SSH port to determine reachability.
- **HTTP_Check**: A connectivity check that sends an HTTPS (falling back to HTTP) HEAD request to the firewall's web interface to determine reachability.
- **Cooldown_Period**: A configurable wait interval that the Health_Check_Scheduler enforces after a failed SSH_Check before retrying that firewall's SSH_Check.
- **Health_Check_Interval**: A user-configurable setting (in seconds) that controls how frequently the Health_Check_Scheduler runs checks for each firewall.
- **Settings_Manager**: The existing component that persists and loads application configuration from the JSON config file.
- **Dashboard**: The web UI views — both the main firewalls list page and the individual firewall dashboard — that display health check status.
- **Firewall_Registry**: The existing component that tracks all registered firewalls.

## Requirements

### Requirement 1: Server-Side Health Check Scheduling

**User Story:** As an administrator, I want health checks to run automatically on a server-side timer, so that results are always fresh without relying on page refreshes.

#### Acceptance Criteria

1. WHEN the application starts, THE Health_Check_Scheduler SHALL begin running SSH_Check and HTTP_Check for every registered firewall at the configured Health_Check_Interval.
2. WHEN a new firewall is registered in the Firewall_Registry, THE Health_Check_Scheduler SHALL begin scheduling health checks for that firewall within one Health_Check_Interval cycle.
3. WHEN a firewall is removed from the Firewall_Registry, THE Health_Check_Scheduler SHALL stop scheduling health checks for that firewall and remove its cached results.
4. THE Health_Check_Scheduler SHALL run as a background daemon thread that does not block application startup or shutdown.
5. WHEN the application shuts down, THE Health_Check_Scheduler SHALL stop all pending checks and release resources cleanly.

### Requirement 2: Shared Health Check Cache

**User Story:** As an administrator, I want health check results to be shared across all logged-in users, so that 10 users viewing the same firewall do not trigger 10 separate check requests.

#### Acceptance Criteria

1. THE Health_Check_Cache SHALL store the most recent SSH_Check and HTTP_Check result for each firewall, including status (online, offline, error, unreachable), timestamp, and any error detail.
2. WHEN the Health_Check_Scheduler completes a check, THE Health_Check_Cache SHALL update the stored result for that firewall and check type atomically.
3. WHEN a user requests health check status via the API, THE Health_Check_Cache SHALL return the cached result without triggering a new check.
4. THE Health_Check_Cache SHALL be thread-safe, supporting concurrent reads from multiple request-handling threads and writes from the Health_Check_Scheduler.
5. THE Health_Check_Cache SHALL include the age of each cached result (seconds since last check) in API responses so the Dashboard can display freshness.

### Requirement 3: SSH Check Cooldown and Back-Off

**User Story:** As an administrator, I want SSH checks to back off after a failure, so that repeated failed connection attempts do not overwhelm the firewall.

#### Acceptance Criteria

1. WHEN an SSH_Check fails for a firewall, THE Health_Check_Scheduler SHALL wait for the Cooldown_Period before retrying the SSH_Check for that firewall.
2. THE Cooldown_Period SHALL default to 60 seconds and be configurable via the Settings_Manager.
3. WHILE the Cooldown_Period is active for a firewall's SSH_Check, THE Health_Check_Scheduler SHALL skip that firewall's SSH_Check and retain the previous failure result in the Health_Check_Cache.
4. WHEN an SSH_Check succeeds after a cooldown, THE Health_Check_Scheduler SHALL reset the cooldown state for that firewall and resume the normal Health_Check_Interval.
5. THE Health_Check_Scheduler SHALL apply cooldown independently per firewall — a failure on one firewall SHALL NOT affect the check schedule of other firewalls.

### Requirement 4: HTTP Check Failure Handling

**User Story:** As an administrator, I want HTTP checks to also apply a wait period after failure, so that the firewall web interface is not hammered with repeated failing requests.

#### Acceptance Criteria

1. WHEN an HTTP_Check fails for a firewall, THE Health_Check_Scheduler SHALL wait for the Cooldown_Period before retrying the HTTP_Check for that firewall.
2. WHILE the Cooldown_Period is active for a firewall's HTTP_Check, THE Health_Check_Scheduler SHALL skip that firewall's HTTP_Check and retain the previous failure result in the Health_Check_Cache.
3. WHEN an HTTP_Check succeeds after a cooldown, THE Health_Check_Scheduler SHALL reset the cooldown state for that firewall and resume the normal Health_Check_Interval.

### Requirement 5: Configurable Health Check Interval

**User Story:** As an administrator, I want to configure how often health checks run, so that I can balance freshness against network load.

#### Acceptance Criteria

1. THE Settings_Manager SHALL support a `health_check_interval` setting with a default value of 30 seconds.
2. THE Settings_Manager SHALL validate that the `health_check_interval` is between 10 and 600 seconds.
3. WHEN the `health_check_interval` setting is changed, THE Health_Check_Scheduler SHALL adopt the new interval within one cycle without requiring an application restart.
4. THE Settings_Manager SHALL support a `health_check_ssh_cooldown` setting with a default value of 60 seconds.
5. THE Settings_Manager SHALL validate that the `health_check_ssh_cooldown` is between 10 and 600 seconds.
6. THE Dashboard settings panel SHALL provide input fields for the Health_Check_Interval and Cooldown_Period.

### Requirement 6: Health Check API Endpoints

**User Story:** As a frontend developer, I want API endpoints that return cached health check results, so that the Dashboard can display status without triggering new checks.

#### Acceptance Criteria

1. THE API SHALL expose a `GET /api/health-checks/<fw_id>` endpoint that returns the cached SSH_Check and HTTP_Check results for a single firewall.
2. THE API SHALL expose a `GET /api/health-checks` endpoint that returns the cached SSH_Check and HTTP_Check results for all registered firewalls in a single response.
3. WHEN a firewall has no cached results yet, THE API SHALL return a status of "pending" for that firewall's checks.
4. THE API response SHALL include for each check: status (online, offline, error, pending), timestamp of last check, age in seconds, and error detail when applicable.
5. THE existing `/api/connectivity/http` and `/api/connectivity/ssh` endpoints (both global and per-firewall scoped) SHALL be updated to read from the Health_Check_Cache instead of performing live checks.
6. IF a requested firewall ID does not exist in the Firewall_Registry, THEN THE API SHALL return a 404 response with a descriptive error message.

### Requirement 7: Individual Firewall Dashboard Display

**User Story:** As an administrator, I want the individual firewall dashboard to show live-updating health check status from the background scheduler, so that I see current status without triggering new checks.

#### Acceptance Criteria

1. THE Dashboard SHALL display the SSH_Check and HTTP_Check status for the current firewall using data from the Health_Check_Cache API.
2. THE Dashboard SHALL poll the Health_Check_Cache API on a client-side interval (matching the Health_Check_Interval or a reasonable UI refresh rate) to update the displayed status.
3. THE Dashboard SHALL display "Unreachable" with a distinct visual indicator when a check reports offline or error status.
4. THE Dashboard SHALL display the age of the cached result so the administrator can see how fresh the data is.
5. THE Dashboard SHALL preserve the existing visual layout of the HTTP Status and SSH Status cards.

### Requirement 8: Main Firewalls List Dashboard Display

**User Story:** As an administrator, I want the main firewalls list page to show health check status for all firewalls, so that I can see at a glance which firewalls are reachable.

#### Acceptance Criteria

1. THE Dashboard SHALL display SSH_Check and HTTP_Check status indicators on each firewall card in the firewalls list view.
2. THE Dashboard SHALL fetch all firewall health check results in a single API call using the bulk `GET /api/health-checks` endpoint.
3. THE Dashboard SHALL poll the bulk health check endpoint on a client-side interval to keep the displayed status current.
4. WHEN a firewall's check status is offline or error, THE Dashboard SHALL display "Unreachable" with a red visual indicator on that firewall's card.
5. WHEN a firewall's check status is online, THE Dashboard SHALL display a green indicator on that firewall's card.

### Requirement 9: Preserve Existing Check Logic

**User Story:** As an administrator, I want the actual SSH and HTTP check logic to remain unchanged, so that the results are consistent with the previous behavior.

#### Acceptance Criteria

1. THE Health_Check_Scheduler SHALL use the same TCP socket connection logic for SSH_Check as the existing `fw_check_ssh` route handler (5-second timeout, port from settings).
2. THE Health_Check_Scheduler SHALL use the same HTTPS-then-HTTP HEAD request logic for HTTP_Check as the existing `fw_check_http` route handler (5-second timeout, SSL verification disabled).
3. THE Health_Check_Scheduler SHALL resolve the firewall host and SSH port from the per-firewall settings, consistent with the existing implementation.
