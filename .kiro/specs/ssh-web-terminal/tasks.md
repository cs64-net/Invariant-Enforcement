# Implementation Plan: SSH Web Terminal

## Overview

Implement an inline SSH terminal on the firewall dashboard using xterm.js + Flask-SocketIO, with pop-out support, session management, rate limiting, and security controls. The implementation builds incrementally: core backend → SocketIO namespace → UI templates → client-side JS → security hardening → wiring and integration.

## Tasks

- [x] 1. Implement RateLimiter core module
  - [x] 1.1 Create `dcm_pfsense_apt_manager/core/rate_limiter.py` with `RateLimiter` class
    - Implement token-bucket algorithm with `check(key, max_requests, window_seconds)` returning `(allowed, retry_after)`
    - Implement `record_failure(key, max_failures, window_seconds)` for tracking SSH failures separately
    - Use in-memory `_buckets` dict with per-key tracking
    - Thread-safe implementation using `threading.Lock`
    - _Requirements: 11.1, 11.2, 11.3_

  - [x] 1.2 Write property tests for RateLimiter (`tests/test_rate_limiter.py`)
    - **Property 18: Rate limiter correctness**
    - Test that at most 10 requests are allowed per minute per key, and at most 5 failures per 5 minutes
    - Test that exceeded limits return `retry_after > 0`
    - **Validates: Requirements 11.1, 11.2, 11.3**

- [x] 2. Implement SSHSessionManager core module
  - [x] 2.1 Create `dcm_pfsense_apt_manager/core/ssh_session_manager.py` with `SSHTerminalSession` dataclass and `SSHSessionManager` class
    - Implement `SSHTerminalSession` with fields: `session_id`, `fw_id`, `user_id`, `ssh_client`, `channel`, `created_at`, `last_activity`, `keep_alive`, `ws_sid`
    - Implement `create_session(fw_id, user_id)` — retrieves credentials from `SettingsManager`, creates `PFSenseSSHClient`, opens interactive shell channel
    - Implement `get_persistent_session(fw_id)` — returns keep-alive session for a firewall if any
    - Implement `attach_websocket(session_id, ws_sid)` and `detach_websocket(session_id)` for WebSocket binding/unbinding
    - Implement `write(session_id, data)` to send data to SSH channel
    - Implement `destroy_session(session_id)` to close SSH and remove from tracking
    - Implement `get_session(session_id)` for lookup
    - Implement `cleanup_stale_sessions(max_idle_seconds=3600)`
    - Enforce one persistent session per firewall when `ssh_keep_alive` is enabled
    - Use `threading.Lock` for thread safety
    - _Requirements: 5.3, 7.1, 7.2, 7.3, 7.4, 7.6, 7.7, 9.1, 9.3_

  - [x] 2.2 Write property test: session creation uses correct credentials
    - **Property 6: Session creation uses correct credentials from Settings**
    - Mock `SettingsManager` and `PFSenseSSHClient`, verify credentials match Settings fields
    - **Validates: Requirements 5.3, 7.1**

  - [x] 2.3 Write property test: disconnect behavior respects keep_alive
    - **Property 9: Disconnect behavior respects keep_alive setting**
    - For `keep_alive=False`, verify session destroyed on detach; for `keep_alive=True`, verify session persists
    - **Validates: Requirements 7.2, 7.3**

  - [x] 2.4 Write property test: session reattachment preserves SSH connection
    - **Property 4: Session reattachment preserves SSH connection**
    - Detach and reattach WebSocket, verify SSH channel remains connected
    - **Validates: Requirements 3.7, 4.4, 5.4, 7.7**

  - [x] 2.5 Write property test: session creation fallback
    - **Property 5: Session creation fallback when no persistent session exists**
    - Request `session_mode=existing` with no persistent session, verify new session created with info message
    - **Validates: Requirements 4.5, 4.6, 13.6**

  - [x] 2.6 Write property test: one persistent session per firewall
    - **Property 11: One persistent session per firewall**
    - Create multiple keep-alive sessions for same firewall, verify at most one persists
    - **Validates: Requirements 7.6**

  - [x] 2.7 Write property test: SSH connection error propagation
    - **Property 10: SSH connection error propagation**
    - Mock SSH failures, verify error returned and no session created
    - **Validates: Requirements 7.4**

- [x] 3. Checkpoint — Core backend modules
  - Ensure all tests pass, ask the user if questions arise.

- [x] 4. Implement TerminalNamespace SocketIO handler and REST route
  - [x] 4.1 Create `dcm_pfsense_apt_manager/web/terminal_routes.py` with `TerminalNamespace` and `fw_terminal_bp` blueprint
    - Implement `TerminalNamespace(Namespace)` on `/terminal` namespace
    - `on_connect(auth)`: validate Flask session auth (`session.get('user_id')`), validate CSRF token from `auth` dict, check rate limit via `RateLimiter`, verify firewall access via `FirewallRegistry`, create or attach SSH session via `SSHSessionManager` based on `session_mode`
    - `on_input(data)`: relay base64-decoded input to SSH channel via `SSHSessionManager.write()`
    - `on_resize(data)`: update SSH channel PTY size with `(rows, cols)`
    - `on_disconnect()`: detach WebSocket, destroy session if not keep_alive
    - Start a background thread per session to read SSH channel output and emit `output` events
    - Implement `terminal_page(fw_id)` REST route at `/fw/<fw_id>/terminal` with `@login_required`, serving `terminal.html`
    - Register blueprint and namespace in `app.py`
    - _Requirements: 5.1, 5.2, 5.5, 6.5, 8.1, 8.2, 8.3, 8.4, 10.1, 10.2, 10.4, 11.1, 11.2, 12.1, 12.2, 12.3, 12.5, 13.1, 13.2, 13.3, 13.4, 13.5, 13.6_

  - [x] 4.2 Write property test: unauthenticated connections rejected
    - **Property 12: Unauthenticated WebSocket connections rejected**
    - Attempt SocketIO connect without valid `user_id` in session, verify rejection
    - **Validates: Requirements 5.2, 8.1**

  - [x] 4.3 Write property test: CSRF token validation
    - **Property 17: CSRF token validation on all terminal endpoints**
    - Attempt connect with missing/invalid CSRF token, verify rejection
    - **Validates: Requirements 10.1, 10.2, 10.4**

  - [x] 4.4 Write property test: data relay round-trip
    - **Property 7: Data relay round-trip**
    - Send input via SocketIO, verify written to SSH channel; mock SSH output, verify emitted as `output` event
    - **Validates: Requirements 5.5**

  - [x] 4.5 Write property test: terminal resize propagation
    - **Property 8: Terminal resize propagation**
    - Send valid `(rows, cols)` via `resize` event, verify SSH channel PTY resized
    - **Validates: Requirements 6.5**

  - [x] 4.6 Write property test: WebSocket input validation
    - **Property 19: WebSocket input validation**
    - Send invalid UTF-8 data, verify connection closed with appropriate code
    - **Validates: Requirements 12.1, 12.5**

  - [x] 4.7 Write property test: WebSocket message size enforcement
    - **Property 20: WebSocket message size enforcement**
    - Send messages larger than 64 KB, verify rejection and connection close
    - **Validates: Requirements 12.2**

  - [x] 4.8 Write property test: credentials never in WebSocket messages
    - **Property 15: Credentials never appear in WebSocket messages**
    - Inspect all emitted SocketIO payloads, verify no SSH credentials present
    - **Validates: Requirements 9.1, 9.2**

- [x] 5. Checkpoint — SocketIO namespace and routes
  - Ensure all tests pass, ask the user if questions arise.

- [x] 6. Implement security tests
  - [x] 6.1 Write property test: firewall access authorization
    - **Property 14: Firewall access authorization**
    - Attempt session creation for non-existent firewall, verify rejection
    - **Validates: Requirements 8.4**

  - [x] 6.2 Write property test: generic error on credential retrieval failure
    - **Property 16: Generic error on credential retrieval failure**
    - Mock `SettingsManager` to raise exception, verify generic error message returned without internal details
    - **Validates: Requirements 9.3**

  - [x] 6.3 Write property test: session expiry terminates WebSocket
    - **Property 13: Session expiry terminates WebSocket**
    - Invalidate Flask session during active connection, verify `session_expired` event emitted
    - **Validates: Requirements 8.3**

  - [x] 6.4 Write property test: REST terminal endpoint authentication
    - **Property 21: REST terminal endpoint authentication**
    - Request `GET /fw/<fw_id>/terminal` without valid session, verify HTTP 403
    - **Validates: Requirements 13.4**

- [x] 7. Implement Dashboard UI changes (`dcm_pfsense_apt_manager/web/templates/dashboard.html`)
  - [x] 7.1 Add SSH Terminal button and Web Interface button to the dashboard action area
    - Add "SSH Terminal" button with terminal icon, disabled with tooltip when no SSH credentials configured
    - Add "Web Interface" button with globe icon, disabled with tooltip when no host configured
    - Both buttons visible regardless of monitoring/enforcement state
    - Web Interface button opens `https://<host>/` in new tab via `window.open()`
    - SSH Terminal button toggles the Terminal Panel
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 2.1, 2.2, 2.3, 2.4, 2.5_

  - [x] 7.2 Add Session Chooser modal to dashboard
    - Bootstrap modal with "New Session" and "Use Existing Session" options
    - Shown only when `ssh_keep_alive` is enabled on SSH Terminal button click
    - Skipped when `ssh_keep_alive` is disabled (opens terminal directly)
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5_

  - [x] 7.3 Add Terminal Panel container to dashboard
    - Collapsible/resizable `<div>` below dashboard content with drag handle
    - Header bar with firewall name/host, connection status indicator, and Pop-Out button
    - xterm.js container element
    - Message area for "session moved to new tab" notification
    - _Requirements: 3.1, 3.2, 3.4, 3.6, 3.8, 5.6, 6.7_

  - [x] 7.4 Write property test: dashboard buttons visible regardless of state
    - **Property 1: Dashboard buttons visible regardless of monitoring/enforcement state**
    - **Validates: Requirements 1.3, 2.3**

  - [x] 7.5 Write property test: button disabled state reflects settings
    - **Property 2: Button disabled state reflects settings**
    - **Validates: Requirements 1.4, 2.4**

  - [x] 7.6 Write property test: web interface URL construction
    - **Property 3: Web interface URL construction**
    - **Validates: Requirements 2.5**

- [x] 8. Implement Terminal Page template and Terminal JS module
  - [x] 8.1 Create `dcm_pfsense_apt_manager/web/templates/terminal.html` — full-screen terminal page
    - Extends `base.html`, loads xterm.js (CDN or bundled)
    - Full-screen xterm.js container
    - Header bar with firewall name/host and connection status indicator
    - Page title includes firewall name and host
    - Reconnects to same SocketIO session via `session_id` query parameter
    - _Requirements: 3.7, 5.7, 6.1, 6.4, 6.6, 6.7_

  - [x] 8.2 Create `dcm_pfsense_apt_manager/web/assets/terminal.js` — client-side terminal module
    - `initTerminal(containerId, fwId, sessionMode, sessionId)` — initialize xterm.js with dark theme, monospace font, 1000-line scrollback
    - `connectWebSocket(fwId, csrfToken, sessionMode, sessionId)` — SocketIO connect to `/terminal` namespace with auth payload
    - Handle `connected`, `output`, `error`, `session_expired`, `info` events
    - `handleResize()` — fit addon, emit `resize` event on window/panel resize
    - `handleCopy()` / `handlePaste()` — clipboard support via Ctrl+C (when selected), Ctrl+V, right-click
    - `showStatus(state)` — update connection status indicator (connecting/connected/disconnected)
    - `popOut(fwId, sessionId)` — open `/fw/<fw_id>/terminal?session_id=<id>` in new tab
    - Display "Connection Lost" with "Reconnect" button on unexpected disconnect
    - Render all SSH output exclusively through xterm.js (no direct DOM injection)
    - Include CSRF token in SocketIO auth payload
    - _Requirements: 3.3, 3.5, 5.1, 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 7.5, 10.3, 12.4_

- [x] 9. Checkpoint — UI templates and client-side JS
  - Ensure all tests pass, ask the user if questions arise.

- [x] 10. Integration and wiring
  - [x] 10.1 Register terminal blueprint and SocketIO namespace in `dcm_pfsense_apt_manager/web/app.py`
    - Import and register `fw_terminal_bp` blueprint
    - Import and register `TerminalNamespace` on `/terminal` namespace with Flask-SocketIO
    - _Requirements: 13.1, 13.2_

  - [x] 10.2 Wire dashboard template context to pass SSH credential state and keep_alive flag
    - Update `fw_routes.py` dashboard route to pass `has_ssh_credentials`, `has_host`, `ssh_keep_alive`, and `csrf_token` to template context
    - _Requirements: 1.4, 2.4, 4.1, 10.3_

  - [x] 10.3 Wire terminal page route to pass firewall context
    - Pass `fw_id`, `fw_name`, `fw_host`, `session_id` (from query param), `csrf_token` to `terminal.html` template
    - _Requirements: 5.7, 13.1, 13.3_

- [x] 11. Final checkpoint — Full integration
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- Property tests validate universal correctness properties using Hypothesis
- Unit tests validate specific examples and edge cases
- Server-side code is Python (Flask, paramiko); client-side is JavaScript (xterm.js, SocketIO)
- All 21 correctness properties from the design are covered by test tasks
