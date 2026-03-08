# Implementation Tasks

## Task 1: Flask-SocketIO Server Setup
- [x] 1.1 Add `flask-socketio` to `requirements.txt`
- [x] 1.2 Initialize SocketIO in `web/app.py` with `async_mode='threading'`, store instance in `app.config['socketio']`
- [x] 1.3 Add `@socketio.on('connect')` handler that checks `session['user_id']` and rejects unauthenticated connections
- [x] 1.4 Add `@socketio.on('request_baseline_status')` handler that returns current baseline match state for all firewalls
- [x] 1.5 Update `main.py` to use `socketio.run()` instead of `app.run()`

## Task 2: MonitoringEngine State-Transition Tracking and Event Emission
- [x] 2.1 Add `_previous_baseline_match: Dict[str, Optional[bool]]` to `MonitoringEngine.__init__`
- [x] 2.2 Add `_emit_baseline_event(fw_id, fw_name, event_type)` method with try/except wrapping `socketio.emit`
- [x] 2.3 Integrate state-transition detection into the monitoring loop: compare current `has_changes` with `_previous_baseline_match[fw_id]`, emit events only on transitions, update tracking dict
- [x] 2.4 Log warning and continue if SocketIO is unavailable during emission

## Task 3: Checkpoint — Verify server-side WebSocket and event emission
- [x] 3. Verify Flask-SocketIO initializes, auth works, and monitoring engine emits events on state transitions

## Task 4: Settings Integration for Central Baseline Sound
- [x] 4.1 Add `central_baseline_sound_enabled: bool = True` field to the Settings dataclass in `settings_manager.py`
- [x] 4.2 Extend GET/POST settings API endpoints to include `central_baseline_sound_enabled`
- [x] 4.3 Add "Baseline Sound Alerts" toggle switch to `central_settings.html` with AJAX save

## Task 5: Client-Side WebSocket Integration in `central_firewalls.html`
- [x] 5.1 Add Socket.IO client JS library include and connect with `reconnectionDelayMax: 30000`
- [x] 5.2 Add sound player: preload `no-auth-change.mp3` and `remediation.mp3` Audio objects, play on drift/restore events respecting sound preference, handle autoplay block
- [x] 5.3 Add toast notification system: fixed-position container, create Bootstrap toasts on events with 8s auto-dismiss
- [x] 5.4 Add card status updater: find card by `data-fw-id`, update status pill and classes on drift/restore events, update summary bar drift count
- [x] 5.5 Add connection resilience: track reconnect attempts, show "Reconnecting"/"Live alerts unavailable" indicators, fallback to polling after 5 failures, resume on reconnect with full status sync

## Task 6: Checkpoint — Verify end-to-end real-time alerts
- [x] 6. Verify dashboard receives WebSocket events, plays sounds, shows toasts, updates cards, and handles reconnection

## Task 7: Property-Based and Unit Tests
- [x] 7.1 Property test 1 & 2: Drift/restore event emission with correct payload (Hypothesis, 100 examples)
- [x] 7.2 Property test 3: Events emitted only on state transitions (Hypothesis, 100 examples)
- [x] 7.3 Property test 4: Sound preference persistence round trip (Hypothesis, 100 examples)
- [x] 7.4 Property test 5: Central and per-firewall sound settings independence (Hypothesis, 100 examples)
- [x] 7.5 Unit test: WebSocket auth rejects unauthenticated connections
- [x] 7.6 Unit test: Settings API GET/POST for `central_baseline_sound_enabled`
- [x] 7.7 Unit test: SocketIO error resilience — monitoring continues when emit raises

## Task 8: Final Checkpoint
- [ ] 8. Run all tests, verify no regressions, confirm end-to-end functionality
