# Settings Credential Update Fix — Bugfix Design

## Overview

When pfSense credentials become invalid (changed on the firewall, typo during update, or network issue), the settings page becomes completely inaccessible. This happens because `get_monitoring_engine()` eagerly creates a `PFSenseClient` that calls `_login()` in its constructor. When login fails, the exception propagates up to `settings_page()`, which catches it and renders with `settings=None` — hiding all forms including the connection form needed to fix the credentials. Additionally, the monitoring engine never refreshes its `pfsense_client` when credentials are updated, so even after a successful credential update, running scans continue using stale credentials.

The fix decouples settings page rendering from pfSense connectivity, and ensures the monitoring engine picks up credential changes.

## Glossary

- **Bug_Condition (C)**: The condition where pfSense credentials are invalid or the firewall is unreachable, causing `PFSenseClient.__init__` to throw during `_login()`, which cascades into `settings_page()` rendering with `settings=None`
- **Property (P)**: The settings page always renders with saved settings visible and editable regardless of pfSense connectivity; the monitoring engine uses current credentials for all connections
- **Preservation**: All existing behavior when credentials are valid — engine creation, settings saving, scanning, enforcement, SSH operations, test connection — must remain unchanged
- **`get_monitoring_engine()`**: Function in `web/app.py` (line 194) that creates or returns the singleton `MonitoringEngine`, including `PFSenseClient` construction
- **`PFSenseClient._login()`**: Method in `core/pfsense_client.py` (line 73) called in `__init__` that establishes an authenticated session with the firewall
- **`settings_page()`**: Route handler in `web/app.py` (line 387) that renders the settings template; on GET, calls `get_monitoring_engine()` which can fail
- **`perform_scan()`**: Method in `core/monitoring_engine.py` (line 174) that reloads `self.settings` but never recreates `self.pfsense_client`

## Bug Details

### Fault Condition

The bug manifests when a user navigates to the settings page and `get_monitoring_engine()` attempts to create a `PFSenseClient` with credentials that fail authentication. The `PFSenseClient.__init__` unconditionally calls `_login()`, which raises `PFSenseAuthenticationError` or `PFSenseConnectionError`. This exception propagates through `get_monitoring_engine()` into `settings_page()`, which catches it and renders with `settings=None`, hiding all configuration forms.

A secondary fault occurs when the monitoring engine is already running: `perform_scan()` reloads `self.settings` (line 186-195 of monitoring_engine.py) but continues using the original `self.pfsense_client` object, which holds stale credentials.

**Formal Specification:**
```
FUNCTION isBugCondition(input)
  INPUT: input of type HTTPRequest to /settings (GET)
  OUTPUT: boolean

  settings := loadSettingsFromDisk()
  RETURN settings.pfsense_credentials_are_invalid
         OR pfsense_host_is_unreachable
         AND monitoringEngine IS None (not yet created or was reset)
         AND PFSenseClient(settings.host, settings.username, settings.password) THROWS exception
         AND settings_page renders with settings=None
END FUNCTION

FUNCTION isBugCondition_staleClient(input)
  INPUT: input of type CredentialUpdateEvent followed by ScanEvent
  OUTPUT: boolean

  RETURN monitoringEngine IS NOT None
         AND monitoringEngine.settings HAS been reloaded with new credentials
         AND monitoringEngine.pfsense_client STILL holds old credentials
END FUNCTION
```

### Examples

- User changes pfSense admin password on the firewall, then navigates to `/settings` → page shows "Settings not loaded" with no forms visible, user cannot enter new password
- User enters a typo in the pfSense password via `/settings/connection`, gets redirected to `/settings` → `get_monitoring_engine()` fails with old (now None) engine, page renders blank
- Monitoring engine is running, user updates credentials via `/settings/connection` (engine set to None), navigates to `/settings` → engine recreation fails, settings page is blank
- Monitoring engine is running a scan, user updates credentials → `perform_scan()` reloads settings but `self.pfsense_client` still uses old password → scan fails with auth error
- User tries `/init` to re-enter credentials → redirected to `/settings` with "already initialized" message → settings page is blank due to the same engine creation failure

## Expected Behavior

### Preservation Requirements

**Unchanged Behaviors:**
- When pfSense credentials are valid, `get_monitoring_engine()` creates the engine and settings page displays full status information exactly as before
- Saving non-connection settings (monitoring frequency, enforcement, syslog, sound, session settings) via POST to `/settings` continues to work correctly
- Initial setup via `/init` with valid credentials tests connection, saves settings, and redirects to baseline management
- Monitoring engine scans and enforces baselines correctly when credentials are valid
- SSH credentials remain independent from pfSense web credentials
- "Test" button on connection form tests with form values without saving

**Scope:**
All inputs where pfSense credentials are valid and the firewall is reachable should be completely unaffected by this fix. This includes:
- Normal settings page loads with working credentials
- All POST operations to save settings
- Monitoring engine scan and enforcement cycles with valid credentials
- SSH-based operations using separate SSH credentials
- Connection test endpoint behavior

## Hypothesized Root Cause

Based on the bug description and code analysis, the root causes are:

1. **Eager Login in PFSenseClient Constructor**: `PFSenseClient.__init__` (line 70) unconditionally calls `self._login()`, making it impossible to construct a client object without a successful network connection. This couples object creation with authentication.

2. **Settings Page Depends on Engine Creation**: `settings_page()` GET handler (line 497-501) calls `get_monitoring_engine()` which must succeed for settings to render. When it fails, the except block renders with `settings=None`, hiding all forms including the one needed to fix credentials.

3. **No Fallback in settings_page()**: The except handler at line 500-502 does not attempt to load settings independently of the engine. It could call `get_settings()` directly (which only reads from disk and never touches the network) but instead passes `settings=None`.

4. **Stale pfsense_client in MonitoringEngine**: `perform_scan()` (line 186-195) reloads `self.settings` from disk to get the latest `baseline_id`, but never checks if credentials changed and never recreates `self.pfsense_client`. The client object retains the original credentials from engine construction.

5. **update_pfsense_connection() Resets Engine Without Graceful Recovery**: `update_pfsense_connection()` (line 503) sets `monitoring_engine = None` after saving new credentials. The next call to `get_monitoring_engine()` tries to create a new engine with the new credentials, but if those credentials are also invalid (or the firewall is temporarily unreachable), the settings page becomes inaccessible.

## Correctness Properties

Property 1: Fault Condition — Settings Page Accessible With Invalid Credentials

_For any_ HTTP GET request to `/settings` where the pfSense credentials stored on disk are invalid or the firewall is unreachable (isBugCondition returns true), the fixed `settings_page()` function SHALL render the settings template with `settings` equal to the saved settings object (not None), all configuration forms visible and editable, and a warning flash message indicating the pfSense connection could not be established.

**Validates: Requirements 2.1, 2.2, 2.4**

Property 2: Fault Condition — Monitoring Engine Uses Updated Credentials

_For any_ credential update event followed by a scan event where the monitoring engine has reloaded settings but still holds a stale `pfsense_client` (isBugCondition_staleClient returns true), the fixed `perform_scan()` or engine recreation logic SHALL ensure the `pfsense_client` uses the current credentials from the reloaded settings, not the original credentials from engine construction.

**Validates: Requirements 2.3**

Property 3: Preservation — Valid Credentials Behavior Unchanged

_For any_ HTTP GET request to `/settings` where pfSense credentials are valid and the firewall is reachable (isBugCondition returns false), the fixed code SHALL produce the same result as the original code: creating the monitoring engine, returning full status information, and rendering the settings page with all data populated.

**Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5, 3.6**

## Fix Implementation

### Changes Required

Assuming our root cause analysis is correct:

**File**: `dcm_pfsense_apt_manager/web/app.py`

**Function**: `settings_page()` (GET handler, lines 497-502)

**Specific Changes**:
1. **Decouple settings loading from engine creation**: In the GET handler, load settings via `get_settings()` first (disk-only, no network). Then attempt `get_monitoring_engine()` separately. If engine creation fails, still render the template with the loaded settings and `status=None`, plus a warning flash message.
   - Change from: `settings = get_settings(); engine = get_monitoring_engine(); ...` in a single try block
   - Change to: Load settings in its own try block, then attempt engine creation in a separate try block with graceful fallback

2. **Graceful fallback in except block**: Replace `settings=None` with the settings loaded from disk. Render with `status=None` to indicate the engine is unavailable, but keep all forms visible.

**File**: `dcm_pfsense_apt_manager/web/app.py`

**Function**: `get_monitoring_engine()` (lines 194-238)

**Specific Changes**:
3. **Allow engine creation to fail gracefully for settings page**: The function itself should continue to raise on failure (other callers like scan/enforcement need to know). The fix is in the caller (`settings_page`), not here.

**File**: `dcm_pfsense_apt_manager/core/monitoring_engine.py`

**Function**: `perform_scan()` (lines 174-240)

**Specific Changes**:
4. **Refresh pfsense_client when credentials change**: After reloading settings (line 186-195), compare the reloaded credentials (`self.settings.pfsense_host`, `self.settings.pfsense_username`, `self.settings.pfsense_password`) with the current `self.pfsense_client` attributes. If they differ, close the old client and create a new `PFSenseClient` with the updated credentials.

**File**: `dcm_pfsense_apt_manager/core/pfsense_client.py`

**Function**: `PFSenseClient.__init__()` (lines 38-72)

**Specific Changes**:
5. **Consider lazy login (optional)**: Add an optional `auto_login=True` parameter to `__init__`. When `False`, skip the `_login()` call, allowing client construction without immediate authentication. This would let callers like `test_connection()` control when login happens. However, this is a larger refactor and may not be necessary if the `settings_page` fix (change 1-2) is sufficient.

**File**: `dcm_pfsense_apt_manager/web/templates/settings.html`

**Specific Changes**:
6. **Handle status=None gracefully**: Ensure the template renders connection forms and settings forms when `settings` is not None but `status` is None. Add conditional display for status-dependent sections (e.g., monitoring status indicators) that gracefully degrade when status is unavailable.

## Testing Strategy

### Validation Approach

The testing strategy follows a two-phase approach: first, surface counterexamples that demonstrate the bug on unfixed code, then verify the fix works correctly and preserves existing behavior.

### Exploratory Fault Condition Checking

**Goal**: Surface counterexamples that demonstrate the bug BEFORE implementing the fix. Confirm or refute the root cause analysis. If we refute, we will need to re-hypothesize.

**Test Plan**: Write tests that mock `PFSenseClient` to raise `PFSenseAuthenticationError` on construction, then call `settings_page()` and inspect the rendered template context. Run these tests on the UNFIXED code to observe failures and understand the root cause.

**Test Cases**:
1. **Settings Page With Invalid Credentials**: Mock `PFSenseClient.__init__` to raise `PFSenseAuthenticationError`, call GET `/settings` → verify `settings` in template context is not None (will fail on unfixed code)
2. **Settings Page After Credential Update Failure**: Call `update_pfsense_connection()` with new credentials, mock `PFSenseClient` to fail, then GET `/settings` → verify forms are visible (will fail on unfixed code)
3. **Stale Client During Scan**: Create engine with credentials A, update settings to credentials B, call `perform_scan()` → verify `pfsense_client` uses credentials B (will fail on unfixed code)
4. **Engine Reset Then Settings Load**: Set `monitoring_engine = None`, mock `PFSenseClient` to fail, GET `/settings` → verify settings still render (will fail on unfixed code)

**Expected Counterexamples**:
- `settings_page()` renders with `settings=None` when `get_monitoring_engine()` raises
- `perform_scan()` uses old credentials from `self.pfsense_client` even after `self.settings` is reloaded
- Possible causes: eager `_login()` in constructor, no fallback in settings_page except block, no client refresh in perform_scan

### Fix Checking

**Goal**: Verify that for all inputs where the bug condition holds, the fixed function produces the expected behavior.

**Pseudocode:**
```
FOR ALL request WHERE isBugCondition(request) DO
  result := settings_page_fixed(request)
  ASSERT result.template_context.settings IS NOT None
  ASSERT result.template_context.settings == loadSettingsFromDisk()
  ASSERT all_forms_visible(result.rendered_html)
  ASSERT warning_message_present(result.flash_messages)
END FOR

FOR ALL (updateEvent, scanEvent) WHERE isBugCondition_staleClient(updateEvent, scanEvent) DO
  result := perform_scan_fixed(scanEvent)
  ASSERT engine.pfsense_client.username == engine.settings.pfsense_username
  ASSERT engine.pfsense_client.password == engine.settings.pfsense_password
END FOR
```

### Preservation Checking

**Goal**: Verify that for all inputs where the bug condition does NOT hold, the fixed function produces the same result as the original function.

**Pseudocode:**
```
FOR ALL request WHERE NOT isBugCondition(request) DO
  ASSERT settings_page_original(request) == settings_page_fixed(request)
END FOR

FOR ALL scanEvent WHERE NOT isBugCondition_staleClient(scanEvent) DO
  ASSERT perform_scan_original(scanEvent) == perform_scan_fixed(scanEvent)
END FOR
```

**Testing Approach**: Property-based testing is recommended for preservation checking because:
- It generates many test cases automatically across the input domain (various valid credential combinations, different settings configurations)
- It catches edge cases that manual unit tests might miss (e.g., empty strings, special characters in passwords)
- It provides strong guarantees that behavior is unchanged for all non-buggy inputs

**Test Plan**: Observe behavior on UNFIXED code first for valid-credential scenarios, then write property-based tests capturing that behavior.

**Test Cases**:
1. **Valid Credentials Settings Load**: Observe that settings page renders correctly with valid credentials on unfixed code, then verify this continues after fix
2. **Non-Connection Settings Save**: Observe that saving monitoring/enforcement/syslog settings works on unfixed code, then verify preservation
3. **Scan With Valid Credentials**: Observe that perform_scan succeeds with valid credentials on unfixed code, then verify identical behavior after fix
4. **Test Connection Endpoint**: Observe that test_pfsense_connection uses form values without saving on unfixed code, then verify preservation

### Unit Tests

- Test `settings_page()` GET with mocked failing `PFSenseClient` — verify settings loaded from disk are passed to template
- Test `settings_page()` GET with mocked successful `PFSenseClient` — verify engine status is passed to template
- Test `perform_scan()` after credential change — verify new `PFSenseClient` is created with updated credentials
- Test `perform_scan()` with unchanged credentials — verify existing `PFSenseClient` is reused
- Test `update_pfsense_connection()` — verify engine is reset and credentials are saved
- Test edge cases: empty password field (should not overwrite), host without protocol prefix, special characters in credentials

### Property-Based Tests

- Generate random valid/invalid credential combinations and verify settings page always renders with settings visible
- Generate random settings configurations and verify non-connection POST saves preserve all fields correctly
- Generate random credential update sequences and verify the monitoring engine always uses the latest credentials for scans
- Generate random interleaving of credential updates and scan events to verify no race conditions in client refresh

### Integration Tests

- Full flow: update credentials via `/settings/connection` → navigate to `/settings` → verify forms visible with new credentials pre-filled
- Full flow: start monitoring → update credentials → trigger scan → verify scan uses new credentials
- Full flow: invalid credentials → settings page loads → correct credentials → engine creates successfully
- Full flow: valid initial setup via `/init` → change password on firewall → settings page still accessible
