# Design Document: Baseline Sound Alerts

## Overview

This feature adds real-time sound and visual alerts to the central firewalls dashboard when baseline drift is detected or restored. It replaces the current file-based sound trigger polling with WebSocket-based (Flask-SocketIO) push notifications from the monitoring engine to connected browser clients.

The system has three main concerns:
1. **Server-side event emission**: The `MonitoringEngine` detects baseline state transitions (match→drift, drift→match) and emits events through Flask-SocketIO.
2. **Client-side alert playback**: The central dashboard JavaScript receives WebSocket events, plays sounds (using existing `.mp3` files), shows toast notifications, and updates firewall card status pills in real time.
3. **Settings integration**: A new `central_baseline_sound_enabled` boolean setting (default `true`) controls whether the central dashboard plays sounds, independent of the per-firewall `sound_enabled` setting.

### Key Design Decisions

- **Flask-SocketIO over raw WebSockets**: Flask-SocketIO provides automatic reconnection, room/namespace support, and integrates cleanly with Flask's session authentication. It also falls back to HTTP long-polling if WebSockets are unavailable.
- **State-transition tracking in MonitoringEngine**: Events are emitted only on state changes (not every scan), using a per-firewall `_previous_baseline_match` dict to track the last known state.
- **Existing polling as fallback**: The 15-second polling loop remains as a reconciliation mechanism if WebSocket events are missed, satisfying Requirement 5.4.
- **Single setting for central dashboard sounds**: The new `central_baseline_sound_enabled` setting is independent of the per-firewall `sound_enabled` to avoid confusion (Requirement 4.5).

## Architecture

```mermaid
sequenceDiagram
    participant ME as MonitoringEngine<br/>(background thread)
    participant SIO as Flask-SocketIO<br/>(server)
    participant WS as WebSocket Client<br/>(browser JS)
    participant UI as Central Dashboard<br/>(DOM)

    ME->>ME: perform_scan() detects drift
    ME->>ME: Check _previous_baseline_match[fw_id]
    alt State changed (match→drift)
        ME->>SIO: socketio.emit('baseline_drift', {fw_id, fw_name, timestamp})
        SIO->>WS: Push event to all connected clients
        WS->>UI: Play no-auth-change.mp3 (if sound enabled)
        WS->>UI: Show toast "Baseline Drift Detected - {fw_name}"
        WS->>UI: Update firewall card status pill (red pulsing)
        WS->>UI: Update summary bar drift count
    end
    alt State changed (drift→match)
        ME->>SIO: socketio.emit('baseline_restore', {fw_id, fw_name, timestamp})
        SIO->>WS: Push event to all connected clients
        WS->>UI: Play remediation.mp3 (if sound enabled)
        WS->>UI: Show toast "Baseline Restored - {fw_name}"
        WS->>UI: Update firewall card status pill (green)
        WS->>UI: Update summary bar drift count
    end
```

```mermaid
graph TB
    subgraph Server
        A[MonitoringEngine._monitoring_loop] -->|state transition| B[emit via SocketIO]
        B --> C[Flask-SocketIO Server]
        D[Settings API] -->|GET /api/central/settings| E[SettingsManager]
        F[Settings API] -->|POST /api/central/settings| E
    end
    subgraph Browser
        C -->|WebSocket| G[SocketIO Client JS]
        G --> H[Sound Player]
        G --> I[Toast Notifications]
        G --> J[Card Status Updater]
        G --> K[Summary Bar Updater]
        L[Settings Toggle] -->|AJAX| F
    end
```

## Components and Interfaces

### 1. Flask-SocketIO Server Setup (`web/app.py`)

Initialize `SocketIO` on the Flask app. Store the `socketio` instance in `app.config` so the monitoring engine can access it.

```python
from flask_socketio import SocketIO

socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')
```

**Authentication**: Use a `@socketio.on('connect')` handler that checks `flask.session['user_id']` and rejects unauthenticated connections.

**Namespace**: Use the default namespace (`/`) for simplicity since this is a single-purpose app.

### 2. Baseline Event Emitter (`core/monitoring_engine.py`)

Add a method `_emit_baseline_event(fw_id, fw_name, event_type)` that:
- Accepts `event_type` as `'baseline_drift'` or `'baseline_restore'`
- Calls `socketio.emit(event_type, payload)` where payload is `{firewall_id, firewall_name, timestamp}`
- Wraps in try/except so SocketIO unavailability doesn't break monitoring (Req 6.4)

Add state tracking:
- `self._previous_baseline_match: Dict[str, Optional[bool]]` — tracks last known baseline match state per firewall
- On each scan result, compare current `has_changes` with previous state
- Emit event only on transitions

### 3. WebSocket Client (`central_firewalls.html` JavaScript)

```javascript
// Connect with session cookie authentication
const socket = io({ transports: ['websocket', 'polling'] });

socket.on('baseline_drift', (data) => { /* play sound, show toast, update card */ });
socket.on('baseline_restore', (data) => { /* play sound, show toast, update card */ });
socket.on('connect', () => { /* request full status sync */ });
socket.on('disconnect', () => { /* show reconnecting indicator */ });
```

**Reconnection**: Socket.IO client has built-in exponential backoff. Configure `reconnectionDelayMax: 30000` (Req 7 / 1.4).

**Fallback after 5 failures**: Track `reconnectAttempt` count. After 5 consecutive failures, show "Live alerts unavailable" and rely on existing polling.

### 4. Sound Player Module (inline JS in `central_firewalls.html`)

- Preload `Audio` objects for both sound files on page load (Req 2.5)
- On event: check `soundEnabled` flag, reset `currentTime = 0`, call `.play()` (Req 2.6)
- Handle autoplay block: catch `play()` promise rejection, show visual indicator, queue sound for next user interaction (Req 2.4)

### 5. Toast Notification System (inline JS in `central_firewalls.html`)

- Create a toast container (fixed position, top-right)
- On event: create Bootstrap toast with firewall name and drift/restore message
- Auto-dismiss after 8 seconds (Req 3.3)

### 6. Card Status Updater (inline JS in `central_firewalls.html`)

- On `baseline_drift`: find card by `data-fw-id`, update status pill to red pulsing "Baseline Drift", add `.drift` class
- On `baseline_restore`: find card by `data-fw-id`, update status pill to green "Baseline Match", add `.healthy` class
- Update summary bar counters (increment/decrement drift count) (Req 5.3)

### 7. Settings API Endpoint (`web/app.py`)

Extend the existing `get_global_settings()` and `update_global_settings()` endpoints to include `central_baseline_sound_enabled`.

### 8. Settings Toggle UI (`central_settings.html`)

Add a toggle switch in the settings page for "Baseline Sound Alerts" that saves via AJAX to the settings API.

### 9. Status Sync on Reconnect

On WebSocket `connect` event, client emits a `request_baseline_status` event. Server responds with current baseline match state for all firewalls so the client can reconcile (Req 7.2).

## Data Models

### WebSocket Event Payloads

```python
# Baseline Drift Event
{
    "firewall_id": str,      # e.g. "fw_abc123"
    "firewall_name": str,    # e.g. "Office Firewall"
    "timestamp": str         # ISO 8601 format
}

# Baseline Restore Event (same structure)
{
    "firewall_id": str,
    "firewall_name": str,
    "timestamp": str
}

# Baseline Status Sync (response to request_baseline_status)
{
    "firewalls": [
        {
            "firewall_id": str,
            "firewall_name": str,
            "has_drift": bool,
            "last_scan_time": str  # ISO 8601 or null
        }
    ]
}
```

### Settings Extension

```python
# New field in Settings dataclass
central_baseline_sound_enabled: bool = True

# Persisted in config.json under:
{
    "central_sound": {
        "baseline_alerts_enabled": true
    }
}
```

### State Tracking in MonitoringEngine

```python
# Per-firewall baseline match state (in-memory only)
_previous_baseline_match: Dict[str, Optional[bool]] = {}
# None = unknown (first scan), True = matches, False = drift
```


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Drift event emission with correct payload

*For any* firewall identifier and firewall name, when the monitoring engine detects a state transition from "matches baseline" to "does not match baseline", a `baseline_drift` event shall be emitted containing the firewall identifier, firewall name, and a valid ISO 8601 timestamp.

**Validates: Requirements 1.2, 6.1**

### Property 2: Restore event emission with correct payload

*For any* firewall identifier and firewall name, when the monitoring engine detects a state transition from "does not match baseline" to "matches baseline", a `baseline_restore` event shall be emitted containing the firewall identifier, firewall name, and a valid ISO 8601 timestamp.

**Validates: Requirements 1.3, 6.2**

### Property 3: Events emitted only on state transitions

*For any* firewall and any sequence of scan results (each being either "matches" or "drift"), events shall be emitted only at points where the state changes (match→drift or drift→match). Consecutive scans with the same result shall not produce additional events.

**Validates: Requirements 6.3**

### Property 4: Sound preference persistence round trip

*For any* boolean value assigned to `central_baseline_sound_enabled`, saving the setting via `SettingsManager` and then loading it back shall return the same boolean value. The default value when no setting has been saved shall be `true`.

**Validates: Requirements 4.2**

### Property 5: Central and per-firewall sound settings independence

*For any* combination of boolean values for `central_baseline_sound_enabled` and `sound_enabled`, setting one shall not change the value of the other when saved and loaded through the `SettingsManager`.

**Validates: Requirements 4.5**

## Error Handling

| Scenario | Handling |
|---|---|
| SocketIO unavailable when emitting | `_emit_baseline_event` catches all exceptions, logs warning, monitoring continues (Req 6.4) |
| Browser blocks audio autoplay | JS catches `play()` promise rejection, shows "Click to enable audio" banner, queues sound for next user interaction (Req 2.4) |
| WebSocket connection lost | Socket.IO client shows "Reconnecting" indicator, uses built-in exponential backoff up to 30s (Req 1.4, 7.1) |
| 5 consecutive reconnect failures | Client switches to "Live alerts unavailable" indicator, falls back to existing 15s polling (Req 7.3) |
| WebSocket reconnect after fallback | Client resumes WebSocket events, removes fallback indicator, requests full status sync (Req 7.2, 7.4) |
| Invalid event payload received | Client-side JS validates payload fields before processing; logs warning and ignores malformed events |
| Settings save failure | API returns error JSON; UI shows error toast; previous setting value remains |

## Testing Strategy

### Property-Based Tests (using Hypothesis)

The project already uses `hypothesis>=6.92.0`. Each correctness property maps to a single property-based test with a minimum of 100 iterations.

- **Property 1 & 2 (event emission)**: Generate random firewall IDs (strings) and names (strings). Mock `socketio.emit`. Simulate state transitions in the baseline event emitter function. Assert emitted event contains all required fields with correct types.
- **Property 3 (state transitions only)**: Generate random lists of booleans representing scan results (`has_changes`). Feed them through the state-tracking logic. Assert events are emitted only at transition indices.
- **Property 4 (settings round trip)**: Generate random booleans. Save via `SettingsManager.set()`, load via `SettingsManager.get()`. Assert round-trip equality. Also test default is `true` on fresh settings.
- **Property 5 (setting independence)**: Generate pairs of random booleans `(central, per_fw)`. Set both, reload, assert each retains its value independently.

Each test must be tagged with a comment:
```python
# Feature: baseline-sound-alerts, Property {N}: {property_text}
```

### Unit Tests

- **WebSocket auth**: Verify unauthenticated connections are rejected (Req 1.5)
- **Settings API**: Verify GET returns current `central_baseline_sound_enabled`, POST updates it
- **Status sync endpoint**: Verify `request_baseline_status` handler returns correct structure for all firewalls
- **SocketIO error resilience**: Verify monitoring continues when `socketio.emit` raises (Req 6.4, edge case)
- **Toast auto-dismiss**: Verify toast configuration uses 8000ms delay (Req 3.3) — frontend test if applicable

### Test Configuration

- Property tests: minimum 100 examples per test (`@settings(max_examples=100)`)
- Use `pytest` as test runner
- Mock `socketio.emit` to capture emitted events without requiring a live WebSocket server
- Use `tmpdir` fixtures for `SettingsManager` to avoid touching real config files
