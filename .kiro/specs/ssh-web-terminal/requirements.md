# Requirements Document

## Introduction

This feature adds two connectivity capabilities to the individual firewall dashboard:

1. A browser-based SSH terminal that opens inline (embedded) within the firewall dashboard page, with an option to pop the terminal out into a dedicated browser tab. The terminal defaults to creating a new SSH session, but when the firewall's "Keep SSH connection alive" (`ssh_keep_alive`) setting is enabled, the user is offered a choice between creating a new session or reusing the existing persistent session. The web terminal provides a polished, modern experience with clipboard (copy/paste) support.

2. A "Web Interface" button that opens the pfSense firewall's own management web UI directly in a new browser tab, allowing administrators to access the firewall's native configuration interface from the dashboard.

All SSH connectivity features are designed with a security-first approach: authenticated sessions, CSRF protection, rate limiting, input sanitization, and zero credential leakage to the browser.

## Glossary

- **Dashboard**: The individual firewall dashboard page rendered at `/fw/<fw_id>/`, showing monitoring status, enforcement, and controls for a specific firewall.
- **Terminal_Panel**: The inline/embedded panel within the Dashboard that renders the interactive SSH terminal, appearing below or alongside existing dashboard content.
- **Terminal_Page**: The dedicated browser page (opened in a new tab via pop-out) that renders the interactive SSH terminal for a specific firewall.
- **SSH_Session_Manager**: The server-side component responsible for creating, tracking, and managing WebSocket-backed SSH sessions between the browser and the target pfSense host.
- **Terminal_Widget**: The client-side xterm.js-based terminal emulator rendered in the browser (within either the Terminal_Panel or Terminal_Page), providing the interactive shell experience.
- **WebSocket_Relay**: The server-side WebSocket endpoint that relays data bidirectionally between the browser Terminal_Widget and the SSH connection to the pfSense host.
- **SSH_Connect_Button**: The UI button on the Dashboard that initiates the SSH web terminal flow, opening the Terminal_Panel inline.
- **Web_Interface_Button**: The UI button on the Dashboard that opens the pfSense management web interface in a new browser tab.
- **Pop_Out_Button**: The UI button within the Terminal_Panel that detaches the terminal session and opens it in a dedicated Terminal_Page browser tab.
- **Session_Chooser**: The UI dialog presented when `ssh_keep_alive` is enabled, allowing the user to select between a new session or the existing persistent session.
- **Settings**: The per-firewall configuration object containing SSH credentials, port, authentication method, and the `ssh_keep_alive` flag.
- **CSRF_Token**: A per-session, per-request token used to protect state-changing endpoints against Cross-Site Request Forgery attacks.
- **Rate_Limiter**: The server-side middleware that restricts the number of requests a user can make to sensitive endpoints within a time window.

## Requirements

### Requirement 1: SSH Connect Button on Firewall Dashboard

**User Story:** As a firewall administrator, I want an "SSH Connect" button on the individual firewall dashboard, so that I can quickly open an inline SSH terminal to the firewall without leaving the page.

#### Acceptance Criteria

1. THE Dashboard SHALL display an SSH_Connect_Button labeled "SSH Terminal" with a terminal icon in the firewall dashboard action area.
2. WHEN the user clicks the SSH_Connect_Button, THE Dashboard SHALL open the Terminal_Panel inline within the current dashboard page.
3. THE SSH_Connect_Button SHALL be visible regardless of the monitoring or enforcement state of the firewall.
4. WHILE the firewall has no configured SSH credentials (empty `ssh_username` or empty `ssh_password` and empty `ssh_private_key`), THE SSH_Connect_Button SHALL display a disabled state with a tooltip indicating that SSH credentials must be configured first.
5. WHEN the Terminal_Panel is already open, THE SSH_Connect_Button SHALL toggle (close) the Terminal_Panel.

### Requirement 2: Web Interface Connect Button on Firewall Dashboard

**User Story:** As a firewall administrator, I want a "Web Interface" button on the firewall dashboard, so that I can quickly access the pfSense management web UI in a new browser tab.

#### Acceptance Criteria

1. THE Dashboard SHALL display a Web_Interface_Button labeled "Web Interface" with a globe/browser icon in the firewall dashboard action area, adjacent to the SSH_Connect_Button.
2. WHEN the user clicks the Web_Interface_Button, THE Dashboard SHALL open the pfSense management web interface URL (e.g., `https://<firewall_host>/`) in a new browser tab.
3. THE Web_Interface_Button SHALL be visible regardless of the monitoring or enforcement state of the firewall.
4. WHILE the firewall has no configured host address, THE Web_Interface_Button SHALL display a disabled state with a tooltip indicating that the firewall host must be configured first.
5. THE Dashboard SHALL construct the web interface URL using the firewall's configured host address from Settings.

### Requirement 3: Inline Terminal Panel and Pop-Out

**User Story:** As a firewall administrator, I want the SSH terminal to appear inline on the dashboard by default with an option to pop it out to a dedicated tab, so that I can work without losing context of the dashboard.

#### Acceptance Criteria

1. THE Terminal_Panel SHALL render within the Dashboard page as an embedded, resizable panel below the existing dashboard content.
2. THE Terminal_Panel SHALL render the Terminal_Widget using the xterm.js library within the inline panel.
3. WHEN the Terminal_Panel opens, THE Terminal_Panel SHALL establish a WebSocket connection to the WebSocket_Relay endpoint for the specified firewall.
4. THE Terminal_Panel SHALL display a Pop_Out_Button in its header bar.
5. WHEN the user clicks the Pop_Out_Button, THE Terminal_Panel SHALL transfer the active terminal session to a new Terminal_Page opened in a dedicated browser tab without disconnecting the SSH session.
6. WHEN the terminal session is popped out to a Terminal_Page, THE Terminal_Panel in the Dashboard SHALL close and display a message indicating the session was moved to a new tab.
7. THE Terminal_Page SHALL render a full-screen Terminal_Widget and reconnect to the same WebSocket session that was active in the Terminal_Panel.
8. THE Terminal_Panel SHALL be collapsible and resizable by the user via drag handle.

### Requirement 4: Session Selection When Keep-Alive Is Enabled

**User Story:** As a firewall administrator, I want to choose between a new SSH session and an existing persistent session when keep-alive is enabled, so that I can reuse a session with updated credentials or start fresh.

#### Acceptance Criteria

1. WHEN the user clicks the SSH_Connect_Button AND the firewall `ssh_keep_alive` setting is enabled, THE Dashboard SHALL display the Session_Chooser dialog before opening the Terminal_Panel.
2. THE Session_Chooser SHALL present two options: "New Session" and "Use Existing Session".
3. WHEN the user selects "New Session" in the Session_Chooser, THE Dashboard SHALL open the Terminal_Panel with a new session request.
4. WHEN the user selects "Use Existing Session" in the Session_Chooser, THE Dashboard SHALL open the Terminal_Panel and attach to the existing persistent session.
5. WHILE the firewall `ssh_keep_alive` setting is disabled, THE Dashboard SHALL skip the Session_Chooser and open the Terminal_Panel directly with a new session request.
6. IF no existing persistent session is available when the user selects "Use Existing Session", THEN THE Terminal_Panel SHALL fall back to creating a new session and display an informational message indicating that no existing session was found.

### Requirement 5: Terminal and WebSocket Relay

**User Story:** As a firewall administrator, I want a fully interactive SSH session in my browser, so that I can manage the firewall via command line without a separate SSH client.

#### Acceptance Criteria

1. WHEN the Terminal_Panel or Terminal_Page loads the Terminal_Widget, THE Terminal_Widget SHALL establish a WebSocket connection to the WebSocket_Relay endpoint for the specified firewall.
2. THE WebSocket_Relay SHALL authenticate the user session before establishing the SSH connection to the target pfSense host.
3. WHEN the WebSocket connection is established with a new session request, THE SSH_Session_Manager SHALL create a new SSH connection using the firewall's configured SSH credentials (host, username, password or private key, port) from Settings.
4. WHEN the WebSocket connection is established with an existing session request AND a persistent session exists, THE SSH_Session_Manager SHALL attach the WebSocket to the existing SSH session.
5. THE WebSocket_Relay SHALL relay all data from the Terminal_Widget to the SSH connection and all data from the SSH connection to the Terminal_Widget in real time.
6. THE Terminal_Panel SHALL display the firewall name and host in its header bar.
7. THE Terminal_Page SHALL display the firewall name and host in the page title and a header bar.

### Requirement 6: Terminal User Experience

**User Story:** As a firewall administrator, I want the SSH terminal to look polished and support copy-paste, so that I can work efficiently and comfortably.

#### Acceptance Criteria

1. THE Terminal_Widget SHALL use a dark theme with a modern monospace font (e.g., "JetBrains Mono", "Fira Code", or system monospace fallback).
2. THE Terminal_Widget SHALL support clipboard copy via Ctrl+C (when text is selected) or right-click context menu.
3. THE Terminal_Widget SHALL support clipboard paste via Ctrl+V or right-click context menu.
4. THE Terminal_Widget SHALL automatically resize to fit the container dimensions (Terminal_Panel or Terminal_Page).
5. WHEN the browser window is resized or the Terminal_Panel is resized, THE Terminal_Widget SHALL recalculate terminal dimensions (rows and columns) and send the updated size to the SSH connection via the WebSocket_Relay.
6. THE Terminal_Widget SHALL support scrollback history of at least 1000 lines.
7. THE Terminal_Panel and Terminal_Page SHALL display a status indicator showing the connection state (connecting, connected, disconnected).

### Requirement 7: SSH Session Management

**User Story:** As a firewall administrator, I want SSH sessions to be properly managed on the server, so that connections are secure and resources are cleaned up.

#### Acceptance Criteria

1. THE SSH_Session_Manager SHALL use the existing PFSenseSSHClient to establish SSH connections, respecting the configured `ssh_auth_method` (password or key), `ssh_port`, and `ssh_sudo_enabled` settings.
2. WHEN the WebSocket connection is closed (user closes the tab, closes the Terminal_Panel, or navigates away), THE SSH_Session_Manager SHALL terminate the associated SSH session unless `ssh_keep_alive` is enabled for the firewall.
3. WHILE `ssh_keep_alive` is enabled for the firewall, THE SSH_Session_Manager SHALL maintain the SSH session after the WebSocket disconnects, allowing future reattachment.
4. IF the SSH connection fails during session creation, THEN THE SSH_Session_Manager SHALL return an error message to the Terminal_Widget with the failure reason.
5. IF the SSH connection drops unexpectedly during an active session, THEN THE Terminal_Widget SHALL display a "Connection Lost" message and offer a "Reconnect" button.
6. THE SSH_Session_Manager SHALL track active sessions per firewall, limiting each firewall to one persistent session when `ssh_keep_alive` is enabled.
7. WHEN a terminal session is popped out from the Terminal_Panel to the Terminal_Page, THE SSH_Session_Manager SHALL maintain the same SSH session without interruption, transferring the WebSocket binding to the new browser tab.

### Requirement 8: Security — Authentication and Authorization

**User Story:** As a firewall administrator, I want all terminal connections to be fully authenticated and authorized, so that unauthorized users cannot access firewall shells.

#### Acceptance Criteria

1. THE WebSocket_Relay SHALL reject WebSocket connections from unauthenticated users (no valid session cookie).
2. THE WebSocket_Relay SHALL use the same authentication mechanism as the existing Flask application routes (session-based authentication via `session.get('user_id')`).
3. IF the user's web session expires during an active terminal session, THEN THE WebSocket_Relay SHALL close the WebSocket connection and THE Terminal_Widget SHALL display a "Session Expired" message with a link to the login page.
4. THE SSH_Session_Manager SHALL verify that the authenticated user has access to the specific firewall before creating or attaching to an SSH session.

### Requirement 9: Security — Credential Protection

**User Story:** As a firewall administrator, I want SSH credentials to remain server-side only, so that credentials are never exposed to the browser.

#### Acceptance Criteria

1. THE SSH_Session_Manager SHALL retrieve SSH credentials from the encrypted Settings store at connection time, and credentials SHALL NOT be sent to or stored in the browser.
2. THE WebSocket_Relay SHALL NOT include SSH credentials, private keys, or passwords in any WebSocket message payload.
3. IF a server-side error occurs during credential retrieval, THEN THE SSH_Session_Manager SHALL return a generic error message to the browser without revealing credential storage details.

### Requirement 10: Security — CSRF Protection

**User Story:** As a firewall administrator, I want all state-changing endpoints to be protected against Cross-Site Request Forgery, so that malicious sites cannot trigger actions on my behalf.

#### Acceptance Criteria

1. THE WebSocket_Relay SHALL validate a CSRF_Token on the initial WebSocket handshake request.
2. THE SSH_Session_Manager REST endpoints SHALL validate a CSRF_Token on all state-changing requests.
3. THE Dashboard SHALL include a valid CSRF_Token in all requests to terminal endpoints.
4. IF a request is received with an invalid or missing CSRF_Token, THEN THE server SHALL reject the request with HTTP 403 and log the CSRF violation.

### Requirement 11: Security — Rate Limiting

**User Story:** As a system administrator, I want rate limiting on sensitive endpoints, so that brute-force attacks and abuse are mitigated.

#### Acceptance Criteria

1. THE Rate_Limiter SHALL limit WebSocket connection attempts to a maximum of 10 per minute per user per firewall.
2. THE Rate_Limiter SHALL limit failed SSH connection attempts to a maximum of 5 per 5 minutes per user per firewall.
3. IF a rate limit is exceeded, THEN THE server SHALL return HTTP 429 (Too Many Requests) with a `Retry-After` header indicating when the user may retry.
4. THE Rate_Limiter SHALL log all rate limit violations with the user ID, firewall ID, and endpoint.

### Requirement 12: Security — Input Sanitization and WebSocket Data Integrity

**User Story:** As a system administrator, I want all WebSocket data to be sanitized and validated, so that injection attacks and malformed data cannot compromise the system.

#### Acceptance Criteria

1. THE WebSocket_Relay SHALL validate that all incoming WebSocket frames are valid UTF-8 or binary data before relaying to the SSH connection.
2. THE WebSocket_Relay SHALL enforce a maximum WebSocket message size of 64 KB to prevent memory exhaustion attacks.
3. THE WebSocket_Relay SHALL reject and log WebSocket messages that contain control sequences known to exploit terminal emulators.
4. THE Terminal_Widget SHALL treat all data received from the WebSocket as untrusted terminal output and render it exclusively through the xterm.js rendering pipeline (no direct DOM injection).
5. IF the WebSocket_Relay receives a malformed WebSocket frame, THEN THE WebSocket_Relay SHALL close the connection with an appropriate WebSocket close code and log the event.

### Requirement 13: Backend API Endpoints

**User Story:** As a developer, I want well-defined API endpoints for the SSH terminal feature, so that the frontend can interact with the session management backend.

#### Acceptance Criteria

1. THE SSH_Session_Manager SHALL expose a REST endpoint `GET /fw/<fw_id>/terminal` that serves the Terminal_Page HTML (for pop-out mode).
2. THE SSH_Session_Manager SHALL expose a WebSocket endpoint `ws /fw/<fw_id>/terminal/ws` that handles the bidirectional data relay.
3. THE REST endpoint SHALL accept an optional query parameter `session_mode` with values `new` or `existing` to control session creation behavior.
4. THE REST endpoint SHALL return HTTP 403 for unauthenticated requests.
5. THE WebSocket endpoint SHALL accept an optional query parameter `session_mode` with values `new` or `existing`.
6. WHEN the WebSocket endpoint receives `session_mode=existing` AND no persistent session exists, THE WebSocket_Relay SHALL create a new session and send an informational message to the Terminal_Widget.
