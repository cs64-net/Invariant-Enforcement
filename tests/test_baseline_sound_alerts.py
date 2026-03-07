"""
Property-based and unit tests for the baseline-sound-alerts feature.

Covers:
  - Property 1 & 2: Drift/restore event emission with correct payload
  - Property 3: Events emitted only on state transitions
  - Property 4: Sound preference persistence round trip
  - Property 5: Central and per-firewall sound settings independence
  - Unit: WebSocket auth rejects unauthenticated connections
  - Unit: Settings API GET/POST for central_baseline_sound_enabled
  - Unit: SocketIO error resilience — monitoring continues when emit raises
"""

import os
import sys
import tempfile
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

# ---------------------------------------------------------------------------
# Werkzeug 3.x compat (same as conftest.py)
# ---------------------------------------------------------------------------
import werkzeug.security as _ws

_orig_gen = _ws.generate_password_hash


def _compat_gen(password, method="pbkdf2:sha256:1000", salt_length=16):
    return _orig_gen(password, method=method, salt_length=salt_length)


_ws.generate_password_hash = _compat_gen

# ---------------------------------------------------------------------------
# Imports
# ---------------------------------------------------------------------------
from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager, Settings
from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_engine_with_mock_socketio():
    """Create a MonitoringEngine with mocked dependencies and a mock SocketIO."""
    pf_client = MagicMock()
    cfg_mgr = MagicMock()
    settings_obj = Settings()
    change_logger = MagicMock()

    engine = MonitoringEngine(pf_client, cfg_mgr, settings_obj, change_logger)

    # Wire up a mock Flask app with a mock socketio
    mock_app = MagicMock()
    mock_socketio = MagicMock()
    mock_app.config = {'socketio': mock_socketio}
    engine.set_app(mock_app)

    return engine, mock_socketio


# Hypothesis strategy for non-empty printable strings (firewall IDs/names)
_fw_str = st.text(
    alphabet=st.characters(whitelist_categories=('L', 'N', 'P', 'Z')),
    min_size=1,
    max_size=50,
).filter(lambda s: s.strip())


# ============================================================================
# Property 1 & 2: Drift/restore event emission with correct payload
# Feature: baseline-sound-alerts, Property 1: Drift event emission with correct payload
# Feature: baseline-sound-alerts, Property 2: Restore event emission with correct payload
# ============================================================================

class TestDriftRestoreEventPayload:
    """Property 1 & 2: For any firewall ID and name, emitting a drift or restore
    event produces a payload with firewall_id, firewall_name, and valid ISO 8601 timestamp."""

    @given(fw_id=_fw_str, fw_name=_fw_str)
    @settings(max_examples=100)
    def test_drift_event_payload(self, fw_id, fw_name):
        # Feature: baseline-sound-alerts, Property 1: Drift event emission with correct payload
        engine, mock_socketio = _make_engine_with_mock_socketio()

        engine._emit_baseline_event(fw_id, fw_name, 'baseline_drift')

        mock_socketio.emit.assert_called_once()
        call_args = mock_socketio.emit.call_args
        event_name = call_args[0][0]
        payload = call_args[0][1]

        assert event_name == 'baseline_drift'
        assert payload['firewall_id'] == fw_id
        assert payload['firewall_name'] == fw_name
        # Validate ISO 8601 timestamp
        ts = payload['timestamp']
        assert ts.endswith('Z')
        datetime.fromisoformat(ts.replace('Z', '+00:00'))

    @given(fw_id=_fw_str, fw_name=_fw_str)
    @settings(max_examples=100)
    def test_restore_event_payload(self, fw_id, fw_name):
        # Feature: baseline-sound-alerts, Property 2: Restore event emission with correct payload
        engine, mock_socketio = _make_engine_with_mock_socketio()

        engine._emit_baseline_event(fw_id, fw_name, 'baseline_restore')

        mock_socketio.emit.assert_called_once()
        call_args = mock_socketio.emit.call_args
        event_name = call_args[0][0]
        payload = call_args[0][1]

        assert event_name == 'baseline_restore'
        assert payload['firewall_id'] == fw_id
        assert payload['firewall_name'] == fw_name
        ts = payload['timestamp']
        assert ts.endswith('Z')
        datetime.fromisoformat(ts.replace('Z', '+00:00'))


# ============================================================================
# Property 3: Events emitted only on state transitions
# Feature: baseline-sound-alerts, Property 3: Events emitted only on state transitions
# ============================================================================

class TestStateTransitionOnly:
    """Property 3: For any sequence of scan results, events are emitted only
    at points where the state changes. Consecutive identical results produce
    no additional events."""

    @given(scan_results=st.lists(st.booleans(), min_size=2, max_size=50))
    @settings(max_examples=100)
    def test_events_only_on_transitions(self, scan_results):
        # Feature: baseline-sound-alerts, Property 3: Events emitted only on state transitions
        engine, mock_socketio = _make_engine_with_mock_socketio()
        fw_id = 'test_fw'

        emitted_events = []

        def capture_emit(event_type, payload):
            emitted_events.append((event_type, payload))

        mock_socketio.emit.side_effect = capture_emit

        for has_changes in scan_results:
            current_matches = not has_changes
            prev = engine._previous_baseline_match.get(fw_id)

            if prev is not None and prev != current_matches:
                if current_matches:
                    engine._emit_baseline_event(fw_id, fw_id, 'baseline_restore')
                else:
                    engine._emit_baseline_event(fw_id, fw_id, 'baseline_drift')

            engine._previous_baseline_match[fw_id] = current_matches

        # Count expected transitions
        expected_transitions = 0
        prev_val = None
        for has_changes in scan_results:
            current_matches = not has_changes
            if prev_val is not None and prev_val != current_matches:
                expected_transitions += 1
            prev_val = current_matches

        assert len(emitted_events) == expected_transitions


# ============================================================================
# Property 4: Sound preference persistence round trip
# Feature: baseline-sound-alerts, Property 4: Sound preference persistence round trip
# ============================================================================

class TestSoundPreferenceRoundTrip:
    """Property 4: For any boolean value assigned to central_baseline_sound_enabled,
    saving and loading returns the same value. Default is True."""

    @given(value=st.booleans())
    @settings(max_examples=100)
    def test_round_trip(self, value):
        # Feature: baseline-sound-alerts, Property 4: Sound preference persistence round trip
        with tempfile.TemporaryDirectory() as tmpdir:
            config_file = os.path.join(tmpdir, 'config.json')
            sm = SettingsManager(config_file)

            settings_obj = sm.load_settings()
            settings_obj.central_baseline_sound_enabled = value
            sm.save_settings(settings_obj)

            loaded = sm.load_settings()
            assert loaded.central_baseline_sound_enabled == value

    def test_default_is_true(self):
        # Feature: baseline-sound-alerts, Property 4: default value
        with tempfile.TemporaryDirectory() as tmpdir:
            config_file = os.path.join(tmpdir, 'config.json')
            sm = SettingsManager(config_file)
            loaded = sm.load_settings()
            assert loaded.central_baseline_sound_enabled is True


# ============================================================================
# Property 5: Central and per-firewall sound settings independence
# Feature: baseline-sound-alerts, Property 5: Central and per-firewall sound settings independence
# ============================================================================

class TestSoundSettingsIndependence:
    """Property 5: For any combination of booleans for central_baseline_sound_enabled
    and sound_enabled, setting one does not change the other."""

    @given(central=st.booleans(), per_fw=st.booleans())
    @settings(max_examples=100)
    def test_independence(self, central, per_fw):
        # Feature: baseline-sound-alerts, Property 5: Central and per-firewall sound settings independence
        with tempfile.TemporaryDirectory() as tmpdir:
            config_file = os.path.join(tmpdir, 'config.json')
            sm = SettingsManager(config_file)

            settings_obj = sm.load_settings()
            settings_obj.central_baseline_sound_enabled = central
            settings_obj.sound_enabled = per_fw
            sm.save_settings(settings_obj)

            loaded = sm.load_settings()
            assert loaded.central_baseline_sound_enabled == central
            assert loaded.sound_enabled == per_fw


# ============================================================================
# Unit test: WebSocket auth rejects unauthenticated connections
# ============================================================================

class TestWebSocketAuth:
    """Unit test: Unauthenticated WebSocket connections are rejected."""

    def test_unauthenticated_connect_rejected(self):
        from dcm_pfsense_apt_manager.web.app import app, socketio

        app.config['TESTING'] = True
        client = socketio.test_client(app)
        # Without a session user_id, the connect handler returns False
        assert not client.is_connected()

    def test_authenticated_connect_accepted(self):
        from dcm_pfsense_apt_manager.web.app import app, socketio

        app.config['TESTING'] = True
        # Create a Flask test client with an authenticated session
        flask_client = app.test_client()
        with flask_client.session_transaction() as sess:
            sess['user_id'] = 'test_admin'
            sess['username'] = 'admin'
            sess['role'] = 'admin'
        # Connect SocketIO using the authenticated Flask test client
        sio_client = socketio.test_client(app, flask_test_client=flask_client)
        assert sio_client.is_connected()
        sio_client.disconnect()


# ============================================================================
# Unit test: Settings API GET/POST for central_baseline_sound_enabled
# ============================================================================

class TestSettingsAPI:
    """Unit test: GET/POST /api/central/settings handles central_baseline_sound_enabled."""

    def _get_authed_client(self):
        from dcm_pfsense_apt_manager.web.app import app
        app.config['TESTING'] = True
        client = app.test_client()
        with client.session_transaction() as sess:
            sess['user_id'] = 'test_admin'
            sess['username'] = 'admin'
            sess['role'] = 'admin'
        return client

    def _reset_global_settings(self):
        """Remove the global settings file so each test starts fresh."""
        from dcm_pfsense_apt_manager.web.app import _GLOBAL_SETTINGS_FILE
        try:
            _GLOBAL_SETTINGS_FILE.unlink(missing_ok=True)
        except TypeError:
            # Python 3.8 doesn't support missing_ok
            try:
                _GLOBAL_SETTINGS_FILE.unlink()
            except FileNotFoundError:
                pass

    def test_get_returns_default_true(self):
        self._reset_global_settings()
        client = self._get_authed_client()
        resp = client.get('/api/global-settings')
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('central_baseline_sound_enabled') is True

    def test_post_updates_setting(self):
        self._reset_global_settings()
        client = self._get_authed_client()
        resp = client.post(
            '/api/global-settings',
            json={'central_baseline_sound_enabled': False},
            content_type='application/json',
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True
        assert data['central_baseline_sound_enabled'] is False

        # Verify GET reflects the change
        resp2 = client.get('/api/global-settings')
        data2 = resp2.get_json()
        assert data2['central_baseline_sound_enabled'] is False
        self._reset_global_settings()


# ============================================================================
# Unit test: SocketIO error resilience — monitoring continues when emit raises
# ============================================================================

class TestSocketIOErrorResilience:
    """Unit test: MonitoringEngine continues when socketio.emit raises."""

    def test_emit_exception_does_not_propagate(self):
        engine, mock_socketio = _make_engine_with_mock_socketio()
        mock_socketio.emit.side_effect = RuntimeError("connection lost")

        # Should NOT raise — the method catches all exceptions
        engine._emit_baseline_event('fw1', 'Firewall 1', 'baseline_drift')

    def test_emit_without_app_does_not_raise(self):
        """When no Flask app is set, _emit_baseline_event logs a warning but doesn't crash."""
        pf_client = MagicMock()
        cfg_mgr = MagicMock()
        settings_obj = Settings()
        change_logger = MagicMock()
        engine = MonitoringEngine(pf_client, cfg_mgr, settings_obj, change_logger)
        # _app is None by default
        engine._emit_baseline_event('fw1', 'Firewall 1', 'baseline_drift')
        # No exception = pass
