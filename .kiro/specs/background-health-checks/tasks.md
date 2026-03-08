# Implementation Plan: Background Health Checks

## Overview

Replace per-client browser polling with a server-side background health check scheduler. Introduces `HealthCheckResult` dataclass, `HealthCheckCache` (thread-safe cache), `HealthCheckScheduler` (daemon thread), and `health_check_routes` Blueprint. Updates existing connectivity endpoints to read from cache, and updates dashboard templates to poll cached results.

## Tasks

- [x] 1. Add health check settings to Settings dataclass and validation
  - [x] 1.1 Add `health_check_interval` and `health_check_ssh_cooldown` fields to the `Settings` dataclass in `dcm_pfsense_apt_manager/core/settings_manager.py`
    - Add `health_check_interval: int = 30` and `health_check_ssh_cooldown: int = 60` fields
    - _Requirements: 5.1, 5.4_
  - [x] 1.2 Add validation rules for the new settings in `SettingsManager._validate_settings()`
    - Validate both fields are within [10, 600] range, raise `SettingsValidationError` if not
    - Follow the existing validation pattern (e.g. `max_workers`, `task_timeout`)
    - _Requirements: 5.2, 5.5_
  - [x] 1.3 Write property test for health check settings validation (Property 5)
    - **Property 5: Health check settings validation**
    - Test that values outside [10, 600] raise `SettingsValidationError` and values within pass
    - Create `tests/test_health_check_settings.py`
    - **Validates: Requirements 5.2, 5.5**

- [x] 2. Implement HealthCheckResult dataclass and HealthCheckCache
  - [x] 2.1 Create `dcm_pfsense_apt_manager/core/health_check_cache.py` with `HealthCheckResult` dataclass and `HealthCheckCache` class
    - `HealthCheckResult` with fields: `status`, `timestamp`, `error`, `extra`
    - `HealthCheckCache` with `threading.Lock`, `_results` dict, `_cooldowns` dict
    - Implement `update()`, `get()`, `get_all()`, `remove()` methods
    - Implement `set_cooldown()`, `is_in_cooldown()`, `clear_cooldown()` methods
    - Implement `to_api_response()` and `to_bulk_api_response()` methods with `age_seconds` calculation
    - Follow the thread-safe pattern from `EngineCache` (lock-protected dict)
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 3.1, 3.3, 3.4, 3.5, 4.1, 4.2, 4.3_
  - [x] 2.2 Write property test for cache store/retrieve round-trip (Property 1)
    - **Property 1: Cache store/retrieve round-trip**
    - Create `tests/test_health_check_cache.py`
    - **Validates: Requirements 2.1**
  - [x] 2.3 Write property test for cooldown activation and check skipping (Property 2)
    - **Property 2: Cooldown activation and check skipping on failure**
    - **Validates: Requirements 3.1, 3.3, 4.1, 4.2**
  - [x] 2.4 Write property test for cooldown reset on success (Property 3)
    - **Property 3: Cooldown reset on success**
    - **Validates: Requirements 3.4, 4.3**
  - [x] 2.5 Write property test for per-firewall cooldown isolation (Property 4)
    - **Property 4: Per-firewall cooldown isolation**
    - **Validates: Requirements 3.5**
  - [x] 2.6 Write property test for age calculation accuracy (Property 9)
    - **Property 9: Age calculation accuracy**
    - **Validates: Requirements 2.5**
  - [x] 2.7 Write property test for thread-safe concurrent cache access (Property 10)
    - **Property 10: Thread-safe concurrent cache access**
    - **Validates: Requirements 2.2, 2.4**
  - [x] 2.8 Write property test for removed firewall cache cleanup (Property 12)
    - **Property 12: Removed firewall cache cleanup**
    - **Validates: Requirements 1.3**

- [x] 3. Checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 4. Implement HealthCheckScheduler
  - [x] 4.1 Create `dcm_pfsense_apt_manager/core/health_check_scheduler.py` with `HealthCheckScheduler` class
    - Constructor takes `registry`, `cache`, `get_fw_settings` callable, `default_interval`, `default_cooldown`
    - Implement `start()` / `stop()` / `is_running()` lifecycle methods using `threading.Event` and daemon thread (follow `MonitoringEngine` pattern)
    - Implement `_run_loop()`: iterate all registered firewalls, read per-fw settings for interval/cooldown, run SSH and HTTP checks, write results to cache, handle cooldowns
    - Implement `_check_ssh(host, port)`: TCP socket connect with 5s timeout — same logic as existing `fw_check_ssh`
    - Implement `_check_http(host)`: HTTPS-then-HTTP HEAD with 5s timeout, SSL verification disabled — same logic as existing `fw_check_http`
    - Implement `_resolve_host(settings)`: strip protocol prefix and port suffix from `pfsense_host`
    - On check failure: call `cache.set_cooldown()` with configured cooldown; on success after cooldown: call `cache.clear_cooldown()`
    - Read `health_check_interval` and `health_check_ssh_cooldown` from settings each cycle so changes take effect without restart
    - Catch exceptions per-firewall so one failure doesn't stop checks for other firewalls
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 3.1, 3.2, 3.3, 3.4, 3.5, 4.1, 4.2, 4.3, 5.3, 9.1, 9.2, 9.3_
  - [x] 4.2 Write property test for host resolution (Property 11)
    - **Property 11: Host resolution strips protocol prefix and port suffix**
    - **Validates: Requirements 9.3**

- [x] 5. Create health check API routes Blueprint
  - [x] 5.1 Create `dcm_pfsense_apt_manager/web/health_check_routes.py` with `health_check_bp` Blueprint
    - `GET /api/health-checks` — return bulk cached results from `HealthCheckCache.to_bulk_api_response()`
    - `GET /api/health-checks/<fw_id>` — return single firewall results from `HealthCheckCache.to_api_response(fw_id)`, return 404 if fw_id not in registry
    - Return `"pending"` status when no cached results exist for a registered firewall
    - Access `HealthCheckCache` and `FirewallRegistry` from `current_app.config`
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6_
  - [x] 5.2 Write property test for single-firewall API response completeness (Property 6)
    - **Property 6: Single-firewall API response completeness**
    - Create `tests/test_health_check_routes.py`
    - **Validates: Requirements 6.1, 6.4**
  - [x] 5.3 Write property test for bulk API returns all cached firewalls (Property 7)
    - **Property 7: Bulk API returns all cached firewalls**
    - **Validates: Requirements 6.2**
  - [x] 5.4 Write property test for unknown firewall returns 404 (Property 8)
    - **Property 8: Unknown firewall returns 404**
    - **Validates: Requirements 6.6**

- [x] 6. Checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 7. Integrate into app lifecycle and update existing endpoints
  - [x] 7.1 Wire `HealthCheckCache` and `HealthCheckScheduler` into `app.py`
    - Instantiate `HealthCheckCache` and `HealthCheckScheduler` after existing concurrency layer init
    - Call `scheduler.start()` on startup
    - Call `scheduler.stop()` in `_graceful_shutdown()` before shutting down other components
    - Store `health_check_cache` and `health_check_scheduler` in `app.config`
    - Register `health_check_bp` Blueprint
    - _Requirements: 1.1, 1.4, 1.5_
  - [x] 7.2 Update existing `fw_check_http` and `fw_check_ssh` in `fw_routes.py` to read from `HealthCheckCache`
    - Read cached results from `current_app.config['health_check_cache']` instead of performing live network checks
    - Return the same JSON response shape so the frontend is unaffected
    - Return `"pending"` if no cached result exists yet
    - _Requirements: 6.5, 9.1, 9.2_
  - [x] 7.3 Update global `check_http_connectivity` and `check_ssh_connectivity` in `app.py` (if they exist) to read from cache
    - Same pattern as 7.2 for the global (non-firewall-scoped) endpoints
    - _Requirements: 6.5_

- [x] 8. Update dashboard templates for cached health check display
  - [x] 8.1 Update the individual firewall dashboard template to poll the health check cache API
    - Replace existing `setInterval` check logic with polling `GET /api/health-checks/<fw_id>`
    - Display SSH and HTTP status, age of cached result, and "Unreachable" indicator for offline/error
    - Preserve existing visual layout of HTTP Status and SSH Status cards
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5_
  - [x] 8.2 Update the main firewalls list template (`firewalls.html`) to show health check status
    - Fetch all results via `GET /api/health-checks` bulk endpoint
    - Display SSH and HTTP status indicators on each firewall card
    - Poll on a client-side interval to keep status current
    - Show green indicator for online, red "Unreachable" for offline/error
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5_
  - [x] 8.3 Add health check interval and cooldown input fields to the firewall settings panel
    - Add input fields for `health_check_interval` and `health_check_ssh_cooldown` in the settings template
    - Wire save logic to persist via the existing settings save endpoint
    - _Requirements: 5.6_

- [x] 9. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- Property tests validate universal correctness properties from the design document
- Unit tests validate specific examples and edge cases
- The design uses Python throughout, so all implementation tasks use Python
