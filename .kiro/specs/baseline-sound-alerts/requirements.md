# Requirements Document

## Introduction

This feature adds real-time sound alerts to the central dashboard when a firewall's baseline status changes to "does not match baseline" (drift detected). The system uses WebSockets (via Flask-SocketIO) to push baseline status change events from the server to connected dashboard clients, replacing the current 15-second polling approach for alert delivery. Sound alert preferences are configurable in the central settings page with a default-on toggle. Existing sound files in `web/sounds/` are used for playback.

## Glossary

- **Central_Dashboard**: The central firewalls page (`central_firewalls.html`) that displays all managed firewalls and their statuses.
- **WebSocket_Server**: A Flask-SocketIO server component that maintains persistent connections with dashboard clients and pushes real-time events.
- **WebSocket_Client**: JavaScript client code running in the browser that connects to the WebSocket_Server and receives baseline status change events.
- **Monitoring_Engine**: The background thread (`MonitoringEngine`) that performs configuration scans and detects baseline drift for each firewall.
- **Settings_Manager**: The component (`SettingsManager`) that persists and loads application settings including sound preferences.
- **Sound_Alert**: An audible notification played in the browser when a baseline drift event is received.
- **Baseline_Drift_Event**: A server-side event emitted when a firewall's configuration scan detects changes compared to the active baseline.
- **Baseline_Restore_Event**: A server-side event emitted when a firewall's configuration returns to matching the baseline after previously being in drift.
- **Central_Settings_Page**: The central settings page (`central_settings.html`) where global preferences including sound alerts are configured.
- **Sound_Preference**: A per-user or global boolean setting controlling whether baseline sound alerts are enabled (default: ON).

## Requirements

### Requirement 1: WebSocket Server Integration

**User Story:** As a system administrator, I want the server to push baseline status changes in real time, so that I receive immediate alerts without waiting for the next polling cycle.

#### Acceptance Criteria

1. THE WebSocket_Server SHALL maintain persistent WebSocket connections with all connected Central_Dashboard clients.
2. WHEN the Monitoring_Engine detects that a firewall's configuration does not match the baseline, THE WebSocket_Server SHALL emit a Baseline_Drift_Event containing the firewall identifier, firewall name, and a timestamp to all connected clients.
3. WHEN the Monitoring_Engine detects that a firewall's configuration has returned to matching the baseline after a previous drift, THE WebSocket_Server SHALL emit a Baseline_Restore_Event containing the firewall identifier, firewall name, and a timestamp to all connected clients.
4. IF the WebSocket connection fails, THEN THE WebSocket_Client SHALL attempt to reconnect using exponential backoff with a maximum interval of 30 seconds.
5. THE WebSocket_Server SHALL require the same session authentication as existing HTTP routes before accepting WebSocket connections.

### Requirement 2: Dashboard Sound Alert Playback

**User Story:** As a system administrator, I want to hear an audible alert on the central dashboard when a firewall drifts from its baseline, so that I can respond to configuration changes immediately even when not looking at the screen.

#### Acceptance Criteria

1. WHEN the WebSocket_Client receives a Baseline_Drift_Event AND the Sound_Preference is enabled, THE Central_Dashboard SHALL play the drift sound alert (`no-auth-change.mp3`) from the existing sounds folder.
2. WHEN the WebSocket_Client receives a Baseline_Restore_Event AND the Sound_Preference is enabled, THE Central_Dashboard SHALL play the remediation sound alert (`remediation.mp3`) from the existing sounds folder.
3. WHILE the Sound_Preference is disabled, THE Central_Dashboard SHALL suppress all baseline sound alerts.
4. IF the browser blocks audio autoplay, THEN THE Central_Dashboard SHALL display a visual indicator prompting the user to enable audio and SHALL queue the alert for playback after user interaction.
5. THE Central_Dashboard SHALL preload sound files on page load to minimize playback latency.
6. WHEN a sound alert is triggered, THE Central_Dashboard SHALL reset the audio element to the beginning before playing, so that rapid successive alerts each produce an audible notification.

### Requirement 3: Visual Alert Notification

**User Story:** As a system administrator, I want to see a visual notification on the central dashboard when baseline drift occurs, so that I have a secondary indicator alongside the sound alert.

#### Acceptance Criteria

1. WHEN the WebSocket_Client receives a Baseline_Drift_Event, THE Central_Dashboard SHALL display a toast notification containing the firewall name and a "Baseline Drift Detected" message.
2. WHEN the WebSocket_Client receives a Baseline_Restore_Event, THE Central_Dashboard SHALL display a toast notification containing the firewall name and a "Baseline Restored" message.
3. THE Central_Dashboard SHALL auto-dismiss toast notifications after 8 seconds.
4. THE Central_Dashboard SHALL update the corresponding firewall card's baseline status pill in real time without requiring a full page refresh or polling cycle.

### Requirement 4: Sound Preference in Settings

**User Story:** As a system administrator, I want to toggle baseline sound alerts on or off in the central settings page, so that I can control whether audible notifications are played.

#### Acceptance Criteria

1. THE Central_Settings_Page SHALL display a toggle switch for "Baseline Sound Alerts" in the sound settings section.
2. THE Settings_Manager SHALL persist the Sound_Preference as a boolean field with a default value of `true` (enabled).
3. WHEN the user changes the Sound_Preference toggle, THE Central_Settings_Page SHALL save the updated preference via the Settings_Manager without requiring a page reload.
4. WHEN the Central_Dashboard loads, THE WebSocket_Client SHALL read the current Sound_Preference from the server and apply the setting to control sound playback.
5. THE Sound_Preference SHALL be independent of the existing per-firewall `sound_enabled` setting, which controls drift/remediation sounds on individual firewall dashboards.

### Requirement 5: Real-Time Dashboard State Synchronization

**User Story:** As a system administrator, I want the central dashboard to reflect baseline status changes immediately, so that the firewall cards always show the current state.

#### Acceptance Criteria

1. WHEN the WebSocket_Client receives a Baseline_Drift_Event, THE Central_Dashboard SHALL update the affected firewall card to show the "Baseline Drift" status pill with a red pulsing indicator.
2. WHEN the WebSocket_Client receives a Baseline_Restore_Event, THE Central_Dashboard SHALL update the affected firewall card to show the "Baseline Match" status pill with a green indicator.
3. WHEN the WebSocket_Client receives a baseline status event, THE Central_Dashboard SHALL update the summary bar drift count without a full status re-fetch.
4. THE Central_Dashboard SHALL continue to use the existing 15-second polling as a fallback to reconcile state if WebSocket events are missed.

### Requirement 6: Server-Side Event Emission from Monitoring Engine

**User Story:** As a system administrator, I want the monitoring engine to emit events when baseline status changes, so that the WebSocket server can relay the changes to connected clients.

#### Acceptance Criteria

1. WHEN the Monitoring_Engine completes a configuration scan that detects drift (configuration does not match baseline), THE Monitoring_Engine SHALL emit a Baseline_Drift_Event through the WebSocket_Server.
2. WHEN the Monitoring_Engine completes a configuration scan that shows the configuration matches the baseline after a previous drift state, THE Monitoring_Engine SHALL emit a Baseline_Restore_Event through the WebSocket_Server.
3. THE Monitoring_Engine SHALL track the previous baseline match state per firewall to emit events only on state transitions (match → drift, or drift → match), not on every scan cycle.
4. IF the WebSocket_Server is unavailable, THEN THE Monitoring_Engine SHALL log a warning and continue normal monitoring operations without interruption.

### Requirement 7: Connection Resilience

**User Story:** As a system administrator, I want the WebSocket connection to recover gracefully from network interruptions, so that I continue receiving alerts after temporary connectivity issues.

#### Acceptance Criteria

1. WHEN the WebSocket connection is lost, THE WebSocket_Client SHALL display a subtle connection status indicator on the Central_Dashboard showing "Reconnecting".
2. WHEN the WebSocket connection is re-established, THE WebSocket_Client SHALL request the current baseline status for all firewalls to synchronize state.
3. IF the WebSocket_Client fails to reconnect after 5 consecutive attempts, THEN THE WebSocket_Client SHALL fall back to the existing polling mechanism and display a "Live alerts unavailable" indicator.
4. WHEN the WebSocket connection is re-established after a fallback, THE WebSocket_Client SHALL resume receiving real-time events and remove the fallback indicator.
