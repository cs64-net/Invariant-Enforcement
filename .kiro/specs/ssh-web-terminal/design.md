# Design Document: SSH Web Terminal

## Overview

This feature adds two connectivity capabilities to the individual firewall dashboard (`/fw/<fw_id>/`):

1. An inline SSH terminal panel powered by xterm.js and Flask-SocketIO, with pop-out to a dedicated browser tab. The terminal connects to the pfSense host via a server-side WebSocket relay that bridges the browser to a paramiko SSH session. When `ssh_keep_alive` is enabled, a session chooser dialog lets the user reuse an existing persistent session or create a new one.

2. A "Web Interface" button that opens the pfSense management URL (`https://<host>/`) directly in a new browser tab. No proxy — just a simple `window.open()`.

The design reuses the existing `PFSenseSSHClient` (paramiko-based), `SettingsManager` (encrypted credential store), `FirewallRegistry`, Flask-SocketIO (already initialized with `async_mode='threading'`), and the session-based authentication (`session.get('user_id')`).

### Key Design Decisions

- **Flask-SocketIO namespaces** for terminal WebSocket traffic (`/terminal`) to isolate it from the existing baseline-alerts SocketIO traffic on the default namespace.
- **Server-side session manager** (`SSHSessionManager`) as a singleton that maps `(fw_id, user_id)` → SSH session, handling lifecycle, keep-alive, and pop-out transfer.
- **No new dependencies** beyond xterm.js (loaded via CDN or bundled). Flask-SocketIO and paramiko are already in `requirements.txt`.
- **CSRF via SocketIO auth payload** — the client sends the CSRF token in the `auth` dict during the SocketIO `connect` event; the server validates it in the `connect` handler.
- **Rate limiting** implemented as a lightweight in-memory token bucket per `(user_id, fw_id)` — no new dependency needed.

## Architecture

```mermaid
graph TB
    subgraph Browser
        DashBtn["SSH Terminal Button"]
        WebBtn["Web Interface Button"]
        SP["Terminal Panel (inline)"]
        TP["Terminal Page (pop-out)"]
        XTerm["xterm.js Widget"]
    end

    subgraph "Flask Server"
        SIO["Flask-SocketIO /terminal namespace"]
        SSM["SSHSessionManager"]
        RL["RateLimiter"]
        Auth["Auth Check (session cookie)"]
        SM["SettingsManager"]
        FR["FirewallRegistry"]
        SSH["PFSenseSSHClient (paramiko)"]
    end

    subgraph "pfSense Host"
        SSHD["SSH Daemon"]
        WebUI["pfSense Web UI"]
    end

    DashBtn -->|click| SP
    SP --> XTerm
    TP --> XTerm
    XTerm <-->|SocketIO /terminal| SIO
    SIO --> Auth
    Auth --> RL
    RL --> SSM
    SSM --> SM
    SSM --> FR
    SSM <-->|paramiko| SSH
    SSH <-->|SSH| SSHD
    WebBtn -->|window.open| WebUI
```

### Data Flow: Terminal Session Lifecycle

```mermaid
sequenceDiagram
    participant B as Browser (xterm.js)
    participant S as SocketIO /terminal
    participant A as Auth + CSRF
    participant R as RateLimiter
    participant M as SSHSessionManager
    participant P as PFSenseSSHClient
    participant F as pfSense SSH

    B->>S: connect(auth={csrf_token, fw_id, session_mode})
    S->>A: validate session cookie + CSRF
    A->>R: check rate limit (user, fw_id)
    R->>M: create_or_attach(fw_id, user_id, session_mode)
    M->>P: connect() [if new session]
    P->>F: SSH handshake
    F-->>P: shell ready
    P-->>M: session established
    M-->>S: session_id
    S-->>B: emit("connected", {session_id})

    loop Interactive I/O
        B->>S: emit("input", data)
        S->>M: write(session_id, data)
        M->>P: channel.send(data)
        P->>F: data
        F-->>P: output
        P-->>M: output
        M-->>S: output
        S-->>B: emit("output", data)
    end

    B->>S: disconnect
    S->>M: detach(session_id, keep_alive?)
    alt keep_alive=false
        M->>P: disconnect()
    else keep_alive=true
        M-->>M: keep session alive
    end
```

## Components and Interfaces

### 1. SSHSessionManager (`dcm_pfsense_apt_manager/core/ssh_session_manager.py`)

Server-side singleton managing the lifecycle of interactive SSH shell sessions.

```python
class SSHTerminalSession:
    """Represents one interactive SSH shell session."""
    session_id: str          # UUID
    fw_id: str
    user_id: str
    ssh_client: PFSenseSSHClient
    channel: paramiko.Channel  # interactive shell channel
    created_at: datetime
    last_activity: datetime
    keep_alive: bool
    ws_sid: Optional[str]    # current SocketIO sid bound to this session

class SSHSessionManager:
    """Manages SSH terminal sessions across all firewalls."""

    def create_session(self, fw_id: str, user_id: str) -> SSHTerminalSession:
        """Create a new SSH session using credentials from SettingsManager."""

    def get_persistent_session(self, fw_id: str) -> Optional[SSHTerminalSession]:
        """Return the keep-alive session for a firewall, if any."""

    def attach_websocket(self, session_id: str, ws_sid: str) -> bool:
        """Bind a SocketIO sid to an existing session (for reattach/pop-out)."""

    def detach_websocket(self, session_id: str) -> None:
        """Unbind the SocketIO sid. Destroy session unless keep_alive."""

    def write(self, session_id: str, data: bytes) -> None:
        """Send data to the SSH channel."""

    def destroy_session(self, session_id: str) -> None:
        """Close SSH connection and remove session from tracking."""

    def get_session(self, session_id: str) -> Optional[SSHTerminalSession]:
        """Look up a session by ID."""

    def cleanup_stale_sessions(self, max_idle_seconds: int = 3600) -> None:
        """Destroy sessions idle beyond threshold."""
```

### 2. Terminal SocketIO Namespace (`dcm_pfsense_apt_manager/web/terminal_routes.py`)

Flask-SocketIO namespace handling the `/terminal` WebSocket events.

```python
class TerminalNamespace(Namespace):
    """SocketIO namespace for SSH terminal relay."""

    def on_connect(self, auth: dict) -> bool:
        """Validate session auth, CSRF token, rate limit. 
        Create or attach SSH session based on auth['session_mode']."""

    def on_input(self, data: dict) -> None:
        """Relay terminal input to SSH channel."""

    def on_resize(self, data: dict) -> None:
        """Update SSH channel PTY size (rows, cols)."""

    def on_disconnect(self) -> None:
        """Detach WebSocket from session. Destroy if not keep_alive."""
```

Additionally, one REST route for the pop-out terminal page:

```python
@fw_terminal_bp.route('/fw/<fw_id>/terminal')
@login_required
def terminal_page(fw_id: str):
    """Serve the full-screen Terminal_Page HTML."""
```

### 3. RateLimiter (`dcm_pfsense_apt_manager/core/rate_limiter.py`)

In-memory token-bucket rate limiter.

```python
class RateLimiter:
    """Per-key rate limiter using token bucket algorithm."""

    def __init__(self):
        self._buckets: dict[str, _Bucket] = {}

    def check(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, Optional[int]]:
        """Return (allowed, retry_after_seconds). retry_after is None if allowed."""

    def record_failure(self, key: str, max_failures: int, window_seconds: int) -> tuple[bool, Optional[int]]:
        """Track failures separately. Return (allowed, retry_after)."""
```

### 4. Dashboard UI Changes (`dashboard.html`)

- Add "SSH Terminal" button and "Web Interface" button to the dashboard action area.
- SSH Terminal button: disabled with tooltip when no SSH credentials configured.
- Web Interface button: disabled with tooltip when no host configured.
- Session Chooser modal (Bootstrap modal) shown when `ssh_keep_alive` is enabled.
- Terminal Panel: collapsible/resizable `<div>` below dashboard content, containing xterm.js instance.
- Pop-Out button in terminal panel header opens `/fw/<fw_id>/terminal?session_id=<id>` in new tab.
- Connection status indicator (connecting/connected/disconnected) in panel header.

### 5. Terminal Page Template (`terminal.html`)

Full-screen terminal page for pop-out mode. Loads xterm.js, connects to the same SocketIO `/terminal` namespace with the transferred `session_id`.

### 6. Terminal Widget JavaScript (`terminal.js`)

Client-side module managing xterm.js lifecycle, SocketIO connection, clipboard, resize, and status display.

```javascript
// Key functions:
initTerminal(containerId, fwId, sessionMode, sessionId)
connectWebSocket(fwId, csrfToken, sessionMode, sessionId)
handleResize()
handleCopy() / handlePaste()
showStatus(state)  // 'connecting' | 'connected' | 'disconnected'
popOut(fwId, sessionId)
```

## Data Models

### SSHTerminalSession (in-memory)

| Field | Type | Description |
|-------|------|-------------|
| `session_id` | `str` | UUID4 identifier |
| `fw_id` | `str` | Firewall ID from registry |
| `user_id` | `str` | Authenticated user ID |
| `ssh_client` | `PFSenseSSHClient` | Paramiko SSH connection |
| `channel` | `paramiko.Channel` | Interactive shell channel |
| `created_at` | `datetime` | Session creation timestamp |
| `last_activity` | `datetime` | Last I/O timestamp |
| `keep_alive` | `bool` | Whether to persist after WS disconnect |
| `ws_sid` | `Optional[str]` | Currently bound SocketIO session ID |

### SocketIO Auth Payload (client → server on connect)

```json
{
  "csrf_token": "<token>",
  "fw_id": "<firewall_id>",
  "session_mode": "new" | "existing",
  "session_id": "<optional, for pop-out reattach>"
}
```

### SocketIO Events

| Event | Direction | Payload | Description |
|-------|-----------|---------|-------------|
| `connected` | server→client | `{session_id, fw_name, fw_host}` | Session established |
| `output` | server→client | `{data: "<base64>"}` | SSH output |
| `input` | client→server | `{data: "<base64>"}` | Terminal input |
| `resize` | client→server | `{rows: int, cols: int}` | PTY resize |
| `error` | server→client | `{message: str, code: str}` | Error notification |
| `session_expired` | server→client | `{login_url: str}` | Auth session expired |
| `info` | server→client | `{message: str}` | Informational (e.g., "no existing session found") |

### Rate Limiter Keys

- WebSocket connections: `ws_connect:{user_id}:{fw_id}` — 10/minute
- SSH failures: `ssh_fail:{user_id}:{fw_id}` — 5/5 minutes

### Existing Models Used (no changes)

- `Settings` dataclass — fields `ssh_username`, `ssh_password`, `ssh_private_key`, `ssh_auth_method`, `ssh_port`, `ssh_keep_alive`, `ssh_sudo_enabled`, `pfsense_host`
- `FirewallProfile` — fields `id`, `name`, `host`
- `PFSenseSSHClient` — reused for SSH connections
- `SettingsManager` — credential retrieval with decryption


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Dashboard buttons visible regardless of monitoring/enforcement state

*For any* combination of monitoring state (running/stopped) and enforcement state (enabled/disabled), the rendered dashboard HTML SHALL contain both the "SSH Terminal" button and the "Web Interface" button.

**Validates: Requirements 1.3, 2.3**

### Property 2: Button disabled state reflects settings

*For any* Settings object, the SSH Terminal button SHALL be disabled if and only if `ssh_username` is empty OR (both `ssh_password` and `ssh_private_key` are empty). The Web Interface button SHALL be disabled if and only if `pfsense_host` is empty.

**Validates: Requirements 1.4, 2.4**

### Property 3: Web interface URL construction

*For any* non-empty firewall host address from Settings, the constructed web interface URL SHALL equal `https://<host>/` (or `http://<host>/` if the host already uses http), and clicking the Web Interface button SHALL target `_blank`.

**Validates: Requirements 2.5**

### Property 4: Session reattachment preserves SSH connection

*For any* active SSH terminal session, detaching the WebSocket (simulating pop-out) and reattaching a new WebSocket with the same `session_id` SHALL succeed, and the underlying SSH channel SHALL remain connected without interruption.

**Validates: Requirements 3.7, 4.4, 5.4, 7.7**

### Property 5: Session creation fallback when no persistent session exists

*For any* firewall where `ssh_keep_alive` is enabled but no persistent session exists, requesting `session_mode=existing` SHALL create a new session and return an informational message. For any firewall where `ssh_keep_alive` is disabled, requesting `session_mode=existing` SHALL also create a new session.

**Validates: Requirements 4.5, 4.6, 13.6**

### Property 6: Session creation uses correct credentials from Settings

*For any* new session creation request for a firewall, the `SSHSessionManager` SHALL read credentials from `SettingsManager` and construct a `PFSenseSSHClient` with the matching `host`, `username`, `password` (or `private_key`), `port`, and `auth_method` from the firewall's Settings.

**Validates: Requirements 5.3, 7.1**

### Property 7: Data relay round-trip

*For any* valid input data sent via the `input` SocketIO event, the data SHALL be written to the SSH channel. For any output data received from the SSH channel, it SHALL be emitted as an `output` SocketIO event to the bound WebSocket client.

**Validates: Requirements 5.5**

### Property 8: Terminal resize propagation

*For any* valid `(rows, cols)` pair (where rows > 0 and cols > 0) sent via the `resize` SocketIO event, the SSH channel PTY SHALL be resized to the specified dimensions.

**Validates: Requirements 6.5**

### Property 9: Disconnect behavior respects keep_alive setting

*For any* active SSH terminal session, when the WebSocket disconnects: if `keep_alive` is `false`, the SSH session SHALL be destroyed; if `keep_alive` is `true`, the SSH session SHALL remain alive and available for future reattachment.

**Validates: Requirements 7.2, 7.3**

### Property 10: SSH connection error propagation

*For any* SSH connection failure (e.g., `SSHConnectionError`, authentication failure, timeout), the `SSHSessionManager` SHALL emit an `error` event to the client containing a failure reason message, and no session SHALL be created.

**Validates: Requirements 7.4**

### Property 11: One persistent session per firewall

*For any* firewall with `ssh_keep_alive` enabled, the `SSHSessionManager` SHALL maintain at most one persistent session. Creating a new keep-alive session for a firewall that already has one SHALL reuse or replace the existing persistent session.

**Validates: Requirements 7.6**

### Property 12: Unauthenticated WebSocket connections rejected

*For any* SocketIO connection attempt to the `/terminal` namespace without a valid `user_id` in the Flask session, the connection SHALL be rejected (return `False` from `on_connect`).

**Validates: Requirements 5.2, 8.1**

### Property 13: Session expiry terminates WebSocket

*For any* active terminal WebSocket session, if the Flask session is invalidated (user_id removed), the server SHALL close the WebSocket and emit a `session_expired` event with a login URL.

**Validates: Requirements 8.3**

### Property 14: Firewall access authorization

*For any* authenticated user attempting to create or attach to an SSH session for a firewall, the `SSHSessionManager` SHALL verify the firewall exists in the `FirewallRegistry` and the user has access. If the firewall does not exist or access is denied, the request SHALL be rejected with an error.

**Validates: Requirements 8.4**

### Property 15: Credentials never appear in WebSocket messages

*For any* SSH terminal session, no SocketIO event payload (`output`, `error`, `connected`, `info`) SHALL contain the SSH password, private key content, or encryption key material from the Settings store.

**Validates: Requirements 9.1, 9.2**

### Property 16: Generic error on credential retrieval failure

*For any* exception raised during credential retrieval from `SettingsManager`, the error message sent to the client SHALL be a generic message (e.g., "Failed to retrieve SSH credentials") and SHALL NOT contain file paths, encryption details, or stack traces.

**Validates: Requirements 9.3**

### Property 17: CSRF token validation on all terminal endpoints

*For any* SocketIO connection to `/terminal` or state-changing REST request to terminal endpoints, if the CSRF token is missing or invalid, the request SHALL be rejected with HTTP 403 (REST) or connection refusal (SocketIO).

**Validates: Requirements 10.1, 10.2, 10.4**

### Property 18: Rate limiter correctness

*For any* user and firewall, the rate limiter SHALL allow at most 10 WebSocket connection attempts per minute and at most 5 failed SSH attempts per 5 minutes. When a limit is exceeded, the response SHALL include HTTP 429 status and a `Retry-After` header indicating when the user may retry.

**Validates: Requirements 11.1, 11.2, 11.3**

### Property 19: WebSocket input validation

*For any* incoming WebSocket message, the relay SHALL validate that the data is valid UTF-8 or binary. Invalid data SHALL be rejected and the connection closed with an appropriate close code.

**Validates: Requirements 12.1, 12.5**

### Property 20: WebSocket message size enforcement

*For any* incoming WebSocket message larger than 64 KB, the relay SHALL reject the message and close the connection.

**Validates: Requirements 12.2**

### Property 21: REST terminal endpoint authentication

*For any* HTTP request to `GET /fw/<fw_id>/terminal` without a valid session, the server SHALL return HTTP 403.

**Validates: Requirements 13.4**

## Error Handling

### SSH Connection Errors

| Error | Source | Handling |
|-------|--------|----------|
| Authentication failure | `PFSenseSSHClient.connect()` | Emit `error` event with "SSH authentication failed" message. Record failure in rate limiter. |
| Connection timeout | `PFSenseSSHClient.connect()` | Emit `error` event with "Connection timed out" message. |
| Host unreachable | `PFSenseSSHClient.connect()` | Emit `error` event with "Host unreachable" message. |
| Connection dropped | SSH channel EOF/closed | Emit `error` event with "Connection lost" and `reconnect: true` flag. If keep_alive, destroy the stale session. |
| Credential retrieval failure | `SettingsManager` | Emit `error` event with generic "Failed to retrieve SSH credentials" message. Log actual error server-side. |

### WebSocket/SocketIO Errors

| Error | Handling |
|-------|----------|
| Unauthenticated connect | Reject connection (return `False` from `on_connect`). |
| Invalid CSRF token | Reject connection. Log CSRF violation. |
| Rate limit exceeded | Reject connection. Emit `error` with retry-after info. |
| Invalid session_id | Emit `error` event with "Session not found". |
| Message too large (>64KB) | Close connection with code 1009 (Message Too Big). Log event. |
| Invalid UTF-8 data | Close connection with code 1007 (Invalid Frame Payload). Log event. |
| Session expired mid-connection | Emit `session_expired` event with login URL. Close connection. |

### Session Management Errors

| Error | Handling |
|-------|----------|
| Firewall not found | Emit `error` with "Firewall not found". |
| No persistent session for reattach | Fall back to new session. Emit `info` message. |
| Stale session (idle > 1 hour) | Destroy session on next cleanup sweep. |
| Duplicate persistent session | Replace old persistent session with new one. |

## Testing Strategy

### Property-Based Testing

Library: **Hypothesis** (already in `requirements.txt`)

Each correctness property from the design document maps to one property-based test. Tests run a minimum of 100 iterations using Hypothesis's `@given` decorator with `@settings(max_examples=100)`.

Each test is tagged with a comment referencing the design property:
```python
# Feature: ssh-web-terminal, Property 1: Dashboard buttons visible regardless of monitoring/enforcement state
```

Key generators needed:
- `st_settings()` — generates random `Settings` objects with varied SSH credential combinations, host values, keep_alive flags
- `st_terminal_input()` — generates random byte strings for terminal I/O
- `st_resize()` — generates valid `(rows, cols)` pairs
- `st_session_mode()` — generates `"new"` or `"existing"`

Properties that require mocking:
- `PFSenseSSHClient.connect()` — mock to avoid real SSH connections
- `SettingsManager.load_settings()` — mock to return generated Settings
- `FirewallRegistry.get_firewall()` — mock to return generated FirewallProfile

### Unit Testing

Unit tests complement property tests for specific examples, edge cases, and integration points:

- Dashboard template rendering with specific credential/host combinations
- Session chooser modal presence when `ssh_keep_alive=True`
- Pop-out terminal page serves correct HTML
- CSRF token included in template context
- Known malicious terminal control sequences are rejected (Req 12.3)
- Malformed WebSocket frames handled gracefully (Req 12.5)
- Rate limiter logging includes user_id, fw_id, endpoint (Req 11.4)
- Connection status indicator states (connecting/connected/disconnected)
- xterm.js scrollback configured to ≥1000 lines (Req 6.6)

### Test File Organization

```
tests/
  test_ssh_session_manager.py    # Properties 4-11 (session lifecycle)
  test_terminal_namespace.py     # Properties 7, 8, 12, 13, 15, 17, 19, 20
  test_rate_limiter.py           # Property 18
  test_terminal_routes.py        # Properties 1, 2, 3, 21
  test_terminal_security.py      # Properties 14, 15, 16, 17
```
