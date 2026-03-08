# Implementation Plan

- [x] 1. Write bug condition exploration test
  - **Property 1: Fault Condition** — Settings Page Inaccessible With Invalid Credentials
  - **CRITICAL**: This test MUST FAIL on unfixed code — failure confirms the bug exists
  - **DO NOT attempt to fix the test or the code when it fails**
  - **NOTE**: This test encodes the expected behavior — it will validate the fix when it passes after implementation
  - **GOAL**: Surface counterexamples that demonstrate the bug exists
  - **Scoped PBT Approach**: Use Hypothesis to generate random credential/host combinations where `PFSenseClient.__init__` raises `PFSenseAuthenticationError` or `PFSenseConnectionError`
  - Create test file `tests/test_settings_credential_bugfix.py`
  - Install `pytest` and `hypothesis` if not present (add to `requirements.txt`)
  - Mock `PFSenseClient.__init__` to raise authentication/connection errors (simulating invalid credentials or unreachable host)
  - Call GET `/settings` via Flask test client
  - Assert that the response template context has `settings` NOT equal to `None` (from `isBugCondition` in design: when `PFSenseClient` constructor throws, `settings_page` should still render with disk-loaded settings)
  - Assert that all configuration forms are present in the rendered HTML (connection form, monitoring form, etc.)
  - Assert that a warning flash message is present indicating pfSense connection failure
  - Also test the stale client condition: create engine with credentials A, update settings on disk to credentials B, call `perform_scan()`, assert `pfsense_client` uses credentials B (from `isBugCondition_staleClient` in design)
  - Run test on UNFIXED code
  - **EXPECTED OUTCOME**: Test FAILS (this is correct — it proves the bug exists: `settings=None` is passed to template, and `pfsense_client` retains stale credentials)
  - Document counterexamples found to understand root cause
  - Mark task complete when test is written, run, and failure is documented
  - _Requirements: 1.1, 1.2, 1.3, 2.1, 2.2, 2.3_

- [x] 2. Write preservation property tests (BEFORE implementing fix)
  - **Property 2: Preservation** — Valid Credentials Behavior Unchanged
  - **IMPORTANT**: Follow observation-first methodology
  - Create preservation tests in `tests/test_settings_credential_bugfix.py` (same file)
  - Observe on UNFIXED code: when `PFSenseClient.__init__` succeeds and engine is created, GET `/settings` renders with `settings` object and `status` object populated
  - Observe on UNFIXED code: POST to `/settings` with non-connection form fields (scan_frequency_seconds, enforcement settings, syslog settings, sound settings, session settings) saves correctly and redirects
  - Observe on UNFIXED code: `perform_scan()` with valid credentials calls `pfsense_client.get_config()` and returns a `ScanResult`
  - Write property-based tests using Hypothesis:
    - For all valid settings configurations (generated host, username, password where `PFSenseClient` succeeds), GET `/settings` returns status 200 with `settings` not None and `status` not None
    - For all valid non-connection POST form data (generated scan frequencies, syslog ports, boolean toggles), settings are saved correctly to disk and response is a redirect
    - For all valid credential states where engine exists and credentials match, `perform_scan()` reuses existing `pfsense_client` (does not recreate)
  - Run tests on UNFIXED code
  - **EXPECTED OUTCOME**: Tests PASS (this confirms baseline behavior to preserve)
  - Mark task complete when tests are written, run, and passing on unfixed code
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6_

- [x] 3. Fix for settings page inaccessible after credential update failure

  - [x] 3.1 Decouple settings loading from engine creation in `settings_page()` GET handler
    - In `dcm_pfsense_apt_manager/web/app.py`, function `settings_page()` (line 497-502)
    - Load settings via `get_settings()` first in its own try block (disk-only, no network call)
    - Then attempt `get_monitoring_engine()` in a separate try block
    - If engine creation fails, render template with `settings=<loaded settings>` and `status=None` plus a warning flash message
    - Replace the current except block that passes `settings=None` with a graceful fallback that always provides the disk-loaded settings
    - _Bug_Condition: isBugCondition(input) where PFSenseClient constructor throws due to invalid credentials or unreachable host_
    - _Expected_Behavior: settings_page renders with settings from disk (not None), all forms visible, warning flash message present_
    - _Preservation: When credentials are valid, behavior is identical — engine is created, status is populated, settings page renders fully_
    - _Requirements: 1.1, 1.2, 1.4, 2.1, 2.2, 2.4_

  - [x] 3.2 Refresh `pfsense_client` in `perform_scan()` when credentials change
    - In `dcm_pfsense_apt_manager/core/monitoring_engine.py`, function `perform_scan()` (line 186-195)
    - After reloading `self.settings` from disk, compare reloaded credentials (`pfsense_host`, `pfsense_username`, `pfsense_password`) with current `self.pfsense_client` attributes (`host`, `username`, `password`)
    - If credentials differ, create a new `PFSenseClient` with the updated credentials and replace `self.pfsense_client`
    - If credentials are unchanged, reuse the existing `pfsense_client` (no-op)
    - _Bug_Condition: isBugCondition_staleClient where engine.settings has new credentials but engine.pfsense_client holds old credentials_
    - _Expected_Behavior: pfsense_client.username == settings.pfsense_username AND pfsense_client.password == settings.pfsense_password after reload_
    - _Preservation: When credentials are unchanged, existing pfsense_client is reused — no unnecessary reconnection_
    - _Requirements: 1.3, 2.3_

  - [x] 3.3 Update `settings.html` template to handle `status=None` gracefully
    - In `dcm_pfsense_apt_manager/web/templates/settings.html`
    - Ensure connection forms and all settings forms render when `settings` is not None but `status` is None
    - Add conditional display for status-dependent sections (monitoring status indicators, scan results) that gracefully degrade when `status` is None
    - Show a "pfSense connection unavailable" indicator when `status` is None but `settings` is present
    - _Bug_Condition: settings_page renders with settings from disk but status=None due to engine creation failure_
    - _Expected_Behavior: All forms visible and editable, status sections show "unavailable" instead of crashing_
    - _Preservation: When status is not None, template renders identically to current behavior_
    - _Requirements: 2.1, 2.2, 2.4_

  - [x] 3.4 Verify bug condition exploration test now passes
    - **Property 1: Expected Behavior** — Settings Page Accessible With Invalid Credentials
    - **IMPORTANT**: Re-run the SAME test from task 1 — do NOT write a new test
    - The test from task 1 encodes the expected behavior (settings not None, forms visible, warning present)
    - When this test passes, it confirms the expected behavior is satisfied
    - Run bug condition exploration test from step 1
    - **EXPECTED OUTCOME**: Test PASSES (confirms bug is fixed)
    - _Requirements: 2.1, 2.2, 2.3, 2.4_

  - [x] 3.5 Verify preservation tests still pass
    - **Property 2: Preservation** — Valid Credentials Behavior Unchanged
    - **IMPORTANT**: Re-run the SAME tests from task 2 — do NOT write new tests
    - Run preservation property tests from step 2
    - **EXPECTED OUTCOME**: Tests PASS (confirms no regressions)
    - Confirm all tests still pass after fix (no regressions)

- [x] 4. Checkpoint — Ensure all tests pass
  - Run full test suite: `pytest tests/test_settings_credential_bugfix.py -v`
  - Verify all exploration tests (Property 1) pass after fix
  - Verify all preservation tests (Property 2) pass after fix
  - Ensure no regressions in existing functionality
  - Ask the user if questions arise
