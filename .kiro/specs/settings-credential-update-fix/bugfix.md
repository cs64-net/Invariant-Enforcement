# Bugfix Requirements Document

## Introduction

Users cannot update pfSense connection credentials (username/password) after the initial setup. When credentials are changed on the pfSense firewall and the user attempts to update them in the application's settings page, the settings page fails to load properly, rendering the application unusable until a full reset is performed. This is caused by the monitoring engine's tight coupling between settings loading and pfSense connection establishment — the `get_monitoring_engine()` function creates a `PFSenseClient` that immediately attempts to log in during construction, and if this login fails (e.g., old cached credentials, or new credentials that don't yet match the firewall), the settings page renders with `settings=None`, hiding all configuration forms and preventing any further credential updates.

## Bug Analysis

### Current Behavior (Defect)

1.1 WHEN a user updates pfSense credentials via the `/settings/connection` endpoint and the settings page subsequently calls `get_monitoring_engine()` which fails to connect with the new credentials THEN the system renders the settings page with `settings=None`, displaying "Settings not loaded" and hiding all settings forms, making it impossible to correct the credentials

1.2 WHEN the monitoring engine is running and pfSense credentials are updated via `/settings/connection`, the engine is set to `None`, but when `get_monitoring_engine()` is called next and `PFSenseClient.__init__` calls `_login()` which fails THEN the system throws an exception and the user cannot access any settings to fix the problem

1.3 WHEN the monitoring engine is actively running scans and the user updates pfSense credentials, the engine reloads `self.settings` during `_perform_scan` but does not recreate `self.pfsense_client` THEN the system continues using the old credentials cached in the `pfsense_client` object, causing authentication failures on subsequent scans

1.4 WHEN a user navigates to the `/init` endpoint to re-enter credentials after a failed update THEN the system redirects to the settings page with a message "Application is already initialized" because the config file exists, providing no way to re-initialize with correct credentials

### Expected Behavior (Correct)

2.1 WHEN a user updates pfSense credentials via the `/settings/connection` endpoint and the monitoring engine cannot connect with the new credentials THEN the system SHALL still load the settings page with the current saved settings visible and editable, allowing the user to correct the credentials

2.2 WHEN `get_monitoring_engine()` fails to create a `PFSenseClient` due to connection or authentication errors THEN the system SHALL gracefully handle the failure and still render the settings page with all configuration forms accessible, displaying a warning that the pfSense connection could not be established

2.3 WHEN the monitoring engine is actively running and pfSense credentials are updated THEN the system SHALL ensure the monitoring engine uses the updated credentials for all subsequent pfSense connections, either by recreating the `pfsense_client` or by refreshing its credentials

2.4 WHEN a user needs to update credentials after initial setup THEN the system SHALL provide a clear and functional path to update credentials through the settings page connection tab without requiring a full application reset

### Unchanged Behavior (Regression Prevention)

3.1 WHEN pfSense credentials are valid and the connection succeeds THEN the system SHALL CONTINUE TO create the monitoring engine and display the settings page with full status information

3.2 WHEN the user saves non-connection settings (monitoring frequency, enforcement, syslog, sound, session settings) via the settings page POST THEN the system SHALL CONTINUE TO save those settings correctly without affecting pfSense connection credentials

3.3 WHEN the user performs initial setup via the `/init` endpoint with valid credentials THEN the system SHALL CONTINUE TO test the connection, save settings, and redirect to baseline management

3.4 WHEN the monitoring engine is running and performing scans with valid credentials THEN the system SHALL CONTINUE TO detect configuration drift and enforce baselines correctly

3.5 WHEN SSH credentials are configured separately from pfSense web credentials THEN the system SHALL CONTINUE TO use SSH credentials for SSH operations and pfSense credentials for web operations independently

3.6 WHEN the user clicks "Test" on the connection form THEN the system SHALL CONTINUE TO test the connection using the form values without saving them
