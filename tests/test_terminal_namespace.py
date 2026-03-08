"""Property-based tests for the TerminalNamespace SocketIO handler.

Tests correctness properties from the SSH Web Terminal design document
related to the /terminal SocketIO namespace.
"""

from unittest.mock import MagicMock, patch

from flask import Flask
from flask_socketio import SocketIO

from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.web.terminal_routes import TerminalNamespace


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

st_user_id = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
    min_size=1,
    max_size=12,
)

st_fw_id = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
    min_size=4,
    max_size=8,
)

# Strategy for invalid/missing user_id values — None or empty string
st_invalid_user_id = st.one_of(
    st.none(),
    st.just(""),
    st.just(0),
    st.just(False),
)


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

def _make_app():
    """Create a minimal Flask + SocketIO app with the TerminalNamespace registered."""
    app = Flask(__name__)
    app.secret_key = "test-secret-key"
    app.config["TESTING"] = True

    # Provide a mock firewall_registry in app config (required by terminal_routes)
    mock_registry = MagicMock()
    app.config["firewall_registry"] = mock_registry

    sio = SocketIO(app, async_mode="threading")
    app.config["socketio"] = sio
    sio.on_namespace(TerminalNamespace("/terminal"))

    return app, sio


# ---------------------------------------------------------------------------
# Property 12: Unauthenticated WebSocket connections rejected
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 12: Unauthenticated WebSocket connections rejected
@given(invalid_user_id=st_invalid_user_id)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_unauthenticated_socketio_connect_rejected(invalid_user_id):
    """For any SocketIO connection attempt to the /terminal namespace without
    a valid user_id in the Flask session, the connection SHALL be rejected
    (return False from on_connect).

    **Validates: Requirements 5.2, 8.1**
    """
    app, sio = _make_app()

    # Patch the module-level _session_manager to avoid real SSH setup
    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", None):
        with app.test_request_context():
            # Create a SocketIO test client — the Flask session will have
            # no user_id (or an invalid one) so on_connect should reject.
            client = sio.test_client(
                app,
                namespace="/terminal",
                flask_test_client=app.test_client(),
            )

            # If invalid_user_id is a falsy value, the session won't have
            # a valid user_id, so the connection must be rejected.
            assert not client.is_connected(namespace="/terminal"), (
                f"Connection should be rejected when user_id={invalid_user_id!r} "
                "but the SocketIO client is connected"
            )


# Feature: ssh-web-terminal, Property 12: Unauthenticated WebSocket connections rejected
@given(invalid_user_id=st_invalid_user_id)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_unauthenticated_connect_with_auth_payload_still_rejected(invalid_user_id):
    """Even when a valid-looking auth payload (csrf_token, fw_id) is provided,
    the connection SHALL still be rejected if user_id is not in the Flask session.

    **Validates: Requirements 5.2, 8.1**
    """
    app, sio = _make_app()

    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", None):
        with app.test_request_context():
            # Provide auth payload that would normally be valid — but session
            # has no user_id, so it must still be rejected.
            client = sio.test_client(
                app,
                namespace="/terminal",
                auth={
                    "csrf_token": "some-token",
                    "fw_id": "test-fw",
                    "session_mode": "new",
                },
                flask_test_client=app.test_client(),
            )

            assert not client.is_connected(namespace="/terminal"), (
                f"Connection should be rejected when user_id={invalid_user_id!r} "
                "even with a valid auth payload"
            )


# Feature: ssh-web-terminal, Property 12: Unauthenticated WebSocket connections rejected
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_authenticated_connect_not_rejected_at_auth_step(user_id, fw_id):
    """Sanity check: when a valid user_id IS present in the Flask session,
    the connection SHALL NOT be rejected at the authentication step.
    (It may still fail at CSRF or later steps, but the auth check passes.)

    This is the positive counterpart to Property 12 — confirming that
    authenticated users are not incorrectly rejected.

    **Validates: Requirements 5.2, 8.1**
    """
    app, sio = _make_app()

    # Mock the firewall registry to return a valid firewall
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Mock SSHSessionManager to avoid real SSH connections
    mock_session = MagicMock()
    mock_session.session_id = "test-session-id"
    mock_session.channel = MagicMock()
    mock_session.channel.closed = True  # Prevent reader thread from running
    mock_session.reader_running = False
    mock_session.ws_sid = None

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session

    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        # Set user_id in the Flask session
        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = "valid-csrf-token"

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": "valid-csrf-token",
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        # With valid user_id + valid CSRF + valid fw_id, the connection
        # should succeed (not rejected at auth step).
        assert client.is_connected(namespace="/terminal"), (
            f"Connection should NOT be rejected when user_id={user_id!r} is valid"
        )


# ---------------------------------------------------------------------------
# Strategies for Property 17
# ---------------------------------------------------------------------------

# Strategy for invalid CSRF tokens — None, empty, or random non-matching strings
st_invalid_csrf_token = st.one_of(
    st.none(),
    st.just(""),
    st.text(
        alphabet=st.sampled_from("abcdef0123456789"),
        min_size=1,
        max_size=64,
    ),
)

# Strategy for a valid CSRF token stored in the session
st_csrf_token = st.text(
    alphabet=st.sampled_from("abcdef0123456789"),
    min_size=16,
    max_size=64,
)


# ---------------------------------------------------------------------------
# Property 17: CSRF token validation on all terminal endpoints
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 17: CSRF token validation on all terminal endpoints
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_csrf_missing_token_rejects_connection(user_id, fw_id):
    """For any authenticated user connecting to /terminal without a CSRF token
    in the auth payload, the connection SHALL be rejected.

    **Validates: Requirements 10.1, 10.2, 10.4**
    """
    app, sio = _make_app()

    mock_mgr = MagicMock()
    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr):
        flask_test_client = app.test_client()

        # Set valid user_id but also a CSRF token in session
        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = "server-side-csrf-token"

        # Connect WITHOUT csrf_token in auth payload
        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "fw_id": fw_id,
                "session_mode": "new",
                # No csrf_token provided
            },
            flask_test_client=flask_test_client,
        )

        assert not client.is_connected(namespace="/terminal"), (
            f"Connection should be rejected when CSRF token is missing "
            f"(user_id={user_id!r}, fw_id={fw_id!r})"
        )


# Feature: ssh-web-terminal, Property 17: CSRF token validation on all terminal endpoints
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    bad_token=st_invalid_csrf_token,
    session_token=st_csrf_token,
)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_csrf_invalid_token_rejects_connection(user_id, fw_id, bad_token, session_token):
    """For any authenticated user connecting to /terminal with an invalid CSRF
    token (one that does not match the server-side session token), the
    connection SHALL be rejected.

    **Validates: Requirements 10.1, 10.2, 10.4**
    """
    from hypothesis import assume

    # Ensure the bad token is actually different from the session token
    assume(bad_token != session_token)

    app, sio = _make_app()

    mock_mgr = MagicMock()
    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = session_token

        # Connect with a CSRF token that does NOT match the session token
        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": bad_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert not client.is_connected(namespace="/terminal"), (
            f"Connection should be rejected when CSRF token is invalid "
            f"(sent={bad_token!r}, expected={session_token!r})"
        )


# Feature: ssh-web-terminal, Property 17: CSRF token validation on all terminal endpoints
@given(user_id=st_user_id, fw_id=st_fw_id, csrf_token=st_csrf_token)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_csrf_valid_token_allows_connection(user_id, fw_id, csrf_token):
    """For any authenticated user connecting to /terminal with a valid CSRF
    token that matches the server-side session token, the connection SHALL
    NOT be rejected at the CSRF validation step.

    This is the positive counterpart — confirming that valid CSRF tokens
    are accepted.

    **Validates: Requirements 10.1, 10.2, 10.4**
    """
    app, sio = _make_app()

    # Mock firewall registry to return a valid firewall
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Mock SSHSessionManager to avoid real SSH connections
    mock_session = MagicMock()
    mock_session.session_id = "test-session-id"
    mock_session.channel = MagicMock()
    mock_session.channel.closed = True  # Prevent reader thread from running
    mock_session.reader_running = False
    mock_session.ws_sid = None

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session

    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = csrf_token

        # Connect with the SAME CSRF token that's in the session
        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": csrf_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert client.is_connected(namespace="/terminal"), (
            f"Connection should be accepted when CSRF token is valid "
            f"(token={csrf_token!r}, user_id={user_id!r})"
        )


# Feature: ssh-web-terminal, Property 17: CSRF token validation on all terminal endpoints
@given(user_id=st_user_id, fw_id=st_fw_id)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_csrf_no_session_token_rejects_connection(user_id, fw_id):
    """For any authenticated user connecting to /terminal when the server-side
    session has no CSRF token stored, the connection SHALL be rejected even
    if the client provides a token — because there is nothing to compare against.

    **Validates: Requirements 10.1, 10.2, 10.4**
    """
    app, sio = _make_app()

    mock_mgr = MagicMock()
    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            # Deliberately do NOT set csrf_token in session

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": "some-token-from-client",
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert not client.is_connected(namespace="/terminal"), (
            f"Connection should be rejected when no CSRF token exists in "
            f"the server session (user_id={user_id!r})"
        )


# ---------------------------------------------------------------------------
# Strategies for Property 7
# ---------------------------------------------------------------------------

# Strategy for valid terminal input — printable ASCII + common control chars
# that are NOT dangerous sequences. We use valid UTF-8 text.
st_terminal_input = st.binary(min_size=1, max_size=256).filter(
    lambda b: _is_valid_utf8(b) and not _has_dangerous_sequences(b)
)


def _is_valid_utf8(data: bytes) -> bool:
    """Check if bytes are valid UTF-8."""
    try:
        data.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False


def _has_dangerous_sequences(data: bytes) -> bool:
    """Check if data contains dangerous terminal control sequences."""
    import re
    pattern = re.compile(
        rb'(\x1b\].*\x07'
        rb'|\x1b\].*\x1b\\'
        rb'|\x1bP.*\x1b\\'
        rb'|\x1b\^.*\x1b\\'
        rb'|\x1b_.*\x1b\\)',
        re.DOTALL,
    )
    return bool(pattern.search(data))


# Strategy for SSH output data — arbitrary bytes that the SSH channel might produce
st_ssh_output = st.binary(min_size=1, max_size=512)


# ---------------------------------------------------------------------------
# Property 7: Data relay round-trip
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 7: Data relay round-trip
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    csrf_token=st_csrf_token,
    terminal_input=st_terminal_input,
)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_data_relay_input_written_to_ssh_channel(user_id, fw_id, csrf_token, terminal_input):
    """For any valid input data sent via the 'input' SocketIO event, the data
    SHALL be written to the SSH channel.

    This tests the input half of the data relay round-trip: client → SSH channel.

    **Validates: Requirements 5.5**
    """
    import base64

    app, sio = _make_app()

    # Mock firewall registry
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Mock SSH session with a channel that tracks writes
    mock_channel = MagicMock()
    mock_channel.closed = True  # Prevent reader thread from looping
    mock_channel.recv_ready.return_value = False
    mock_channel.exit_status_ready.return_value = True

    mock_session = MagicMock()
    mock_session.session_id = "relay-test-session"
    mock_session.channel = mock_channel
    mock_session.reader_running = False
    mock_session.ws_sid = None

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session

    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = csrf_token

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": csrf_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert client.is_connected(namespace="/terminal"), (
            "Client must be connected to test input relay"
        )

        # Send input event with base64-encoded terminal data
        encoded_input = base64.b64encode(terminal_input).decode('ascii')
        client.emit("input", {"data": encoded_input}, namespace="/terminal")

        # Verify the data was written to the SSH channel via SSHSessionManager.write
        mock_mgr.write.assert_called_once_with("relay-test-session", terminal_input)


# Feature: ssh-web-terminal, Property 7: Data relay round-trip
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    csrf_token=st_csrf_token,
    ssh_output=st_ssh_output,
)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_data_relay_ssh_output_emitted_to_client(user_id, fw_id, csrf_token, ssh_output):
    """For any output data received from the SSH channel, it SHALL be emitted
    as an 'output' SocketIO event to the bound WebSocket client.

    This tests the output half of the data relay round-trip: SSH channel → client.

    **Validates: Requirements 5.5**
    """
    import base64
    import time

    app, sio = _make_app()

    # Mock firewall registry
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Create a mock channel that produces output once, then appears closed.
    # recv_ready() returns True on first call, then False.
    # recv() returns the ssh_output bytes on first call.
    # After that, exit_status_ready returns True to stop the reader.
    recv_call_count = {"n": 0}
    recv_ready_count = {"n": 0}

    def mock_recv_ready():
        recv_ready_count["n"] += 1
        if recv_ready_count["n"] == 1:
            return True
        return False

    def mock_recv(size):
        recv_call_count["n"] += 1
        if recv_call_count["n"] == 1:
            return ssh_output
        return b""

    def mock_exit_status_ready():
        # After first recv_ready returns False, signal exit
        return recv_ready_count["n"] > 1

    mock_channel = MagicMock()
    mock_channel.closed = False
    mock_channel.recv_ready = mock_recv_ready
    mock_channel.recv = mock_recv
    mock_channel.exit_status_ready = mock_exit_status_ready

    mock_session = MagicMock()
    mock_session.session_id = "output-test-session"
    mock_session.channel = mock_channel
    mock_session.reader_running = False
    mock_session.ws_sid = None

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session

    # Make attach_websocket actually set ws_sid on the mock session
    # so the output reader thread can route output to the test client
    def _mock_attach(sid, ws_sid):
        mock_session.ws_sid = ws_sid
        return True
    mock_mgr.attach_websocket.side_effect = _mock_attach

    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    # Use a fresh RateLimiter per example to avoid cross-example rate limiting
    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = csrf_token

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": csrf_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert client.is_connected(namespace="/terminal"), (
            "Client must be connected to test output relay"
        )

        # Give the background reader thread time to read and emit
        time.sleep(0.3)

        # Collect received events from the client
        received = client.get_received(namespace="/terminal")

        # Find 'output' events in the received messages
        output_events = [
            msg for msg in received
            if msg.get("name") == "output"
        ]

        assert len(output_events) >= 1, (
            f"Expected at least one 'output' event but got {len(output_events)}. "
            f"All received: {received}"
        )

        # Verify the output data matches what the SSH channel produced
        output_payload = output_events[0]["args"][0]
        decoded_output = base64.b64decode(output_payload["data"])
        assert decoded_output == ssh_output, (
            f"Output data mismatch: expected {ssh_output!r}, got {decoded_output!r}"
        )


# ---------------------------------------------------------------------------
# Strategies for Property 8
# ---------------------------------------------------------------------------

# Strategy for valid terminal dimensions — positive integers within
# reasonable bounds (1–500 rows, 1–500 cols).
st_rows = st.integers(min_value=1, max_value=500)
st_cols = st.integers(min_value=1, max_value=500)


# ---------------------------------------------------------------------------
# Property 8: Terminal resize propagation
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 8: Terminal resize propagation
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    csrf_token=st_csrf_token,
    rows=st_rows,
    cols=st_cols,
)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_resize_propagates_to_ssh_channel(user_id, fw_id, csrf_token, rows, cols):
    """For any valid (rows, cols) pair (where rows > 0 and cols > 0) sent via
    the 'resize' SocketIO event, the SSH channel PTY SHALL be resized to the
    specified dimensions.

    **Validates: Requirements 6.5**
    """
    app, sio = _make_app()

    # Mock firewall registry
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Mock SSH session with a channel that tracks resize_pty calls
    mock_channel = MagicMock()
    mock_channel.closed = True  # Prevent reader thread from looping
    mock_channel.recv_ready.return_value = False
    mock_channel.exit_status_ready.return_value = True

    mock_session = MagicMock()
    mock_session.session_id = "resize-test-session"
    mock_session.channel = mock_channel
    mock_session.reader_running = False
    mock_session.ws_sid = None

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session

    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = csrf_token

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": csrf_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert client.is_connected(namespace="/terminal"), (
            "Client must be connected to test resize propagation"
        )

        # Send resize event with valid rows and cols
        client.emit("resize", {"rows": rows, "cols": cols}, namespace="/terminal")

        # Verify the SSH channel PTY was resized with the correct dimensions
        mock_channel.resize_pty.assert_called_once_with(width=cols, height=rows)


# ---------------------------------------------------------------------------
# Strategies for Property 19
# ---------------------------------------------------------------------------

# Strategy for generating byte sequences that are NOT valid UTF-8.
# We build bytes that contain known-invalid UTF-8 patterns:
#   - Continuation bytes (0x80-0xBF) without a leading byte
#   - Overlong encodings
#   - Truncated multi-byte sequences
#   - Bytes 0xFE and 0xFF which are never valid in UTF-8
st_invalid_utf8 = st.one_of(
    # Single continuation byte (0x80-0xBF) — always invalid on its own
    st.integers(min_value=0x80, max_value=0xBF).map(lambda b: bytes([b])),
    # 0xFE or 0xFF — never valid in UTF-8
    st.sampled_from([b'\xfe', b'\xff']),
    # Truncated 2-byte sequence: leading byte 0xC2-0xDF without continuation
    st.integers(min_value=0xC2, max_value=0xDF).map(lambda b: bytes([b])),
    # Truncated 3-byte sequence: leading byte 0xE0-0xEF + only one continuation
    st.tuples(
        st.integers(min_value=0xE0, max_value=0xEF),
        st.integers(min_value=0x80, max_value=0xBF),
    ).map(lambda t: bytes([t[0], t[1]])),
    # Truncated 4-byte sequence: leading byte 0xF0-0xF4 + only one or two continuations
    st.tuples(
        st.integers(min_value=0xF0, max_value=0xF4),
        st.integers(min_value=0x80, max_value=0xBF),
    ).map(lambda t: bytes([t[0], t[1]])),
    # Overlong encoding of '/' (U+002F): 0xC0 0xAF
    st.just(b'\xc0\xaf'),
    # Invalid leading byte 0xC0 or 0xC1 (overlong range)
    st.sampled_from([b'\xc0\x80', b'\xc1\xbf']),
).filter(lambda b: not _is_valid_utf8(b))


# ---------------------------------------------------------------------------
# Property 19: WebSocket input validation
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 19: WebSocket input validation
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    csrf_token=st_csrf_token,
    invalid_data=st_invalid_utf8,
)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_websocket_input_invalid_utf8_rejected(user_id, fw_id, csrf_token, invalid_data):
    """For any incoming WebSocket message containing invalid UTF-8 data,
    the relay SHALL reject the data and close the connection with an
    appropriate error code.

    The test generates invalid UTF-8 byte sequences, base64-encodes them,
    sends them via the 'input' event, and verifies that an error event is
    emitted with code 'INVALID_UTF8' and the connection is closed.

    **Validates: Requirements 12.1, 12.5**
    """
    import base64
    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    app, sio = _make_app()

    # Mock firewall registry
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Mock SSH session
    mock_channel = MagicMock()
    mock_channel.closed = True
    mock_channel.recv_ready.return_value = False
    mock_channel.exit_status_ready.return_value = True

    mock_session = MagicMock()
    mock_session.session_id = "utf8-validation-session"
    mock_session.channel = mock_channel
    mock_session.reader_running = False
    mock_session.ws_sid = None

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session

    # Use a fresh RateLimiter per example to avoid cross-example rate limiting
    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = csrf_token

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": csrf_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert client.is_connected(namespace="/terminal"), (
            "Client must be connected before sending invalid input"
        )

        # Base64-encode the invalid UTF-8 bytes and send as input
        encoded_data = base64.b64encode(invalid_data).decode('ascii')
        client.emit("input", {"data": encoded_data}, namespace="/terminal")

        # The server emits an error event and then calls disconnect().
        # After disconnect, the test client's get_received() raises RuntimeError.
        # Instead, inspect the queued events directly from the client's queue.
        queued = [
            pkt for pkt in client.queue
            if pkt.get("namespace") == "/terminal"
        ]

        # Find error events with INVALID_UTF8 code
        error_events = [
            msg for msg in queued
            if msg.get("name") == "error"
            and msg["args"][0].get("code") == "INVALID_UTF8"
        ]

        assert len(error_events) >= 1, (
            f"Expected an 'error' event with code 'INVALID_UTF8' for invalid "
            f"UTF-8 data {invalid_data!r}, but got queued events: {queued}"
        )

        # Verify the error message is descriptive
        error_payload = error_events[0]["args"][0]
        assert "message" in error_payload, (
            "Error event should contain a 'message' field"
        )

        # Verify the connection was closed by the server
        assert not client.is_connected(namespace="/terminal"), (
            "Connection should be closed after receiving invalid UTF-8 data"
        )

        # Verify the data was NOT written to the SSH channel
        mock_mgr.write.assert_not_called()


# ---------------------------------------------------------------------------
# Strategies for Property 20
# ---------------------------------------------------------------------------

# The MAX_WS_MESSAGE_SIZE in terminal_routes.py is 64 * 1024 = 65536 bytes.
# The check is on the raw base64 string length: len(raw_b64) > 65536.
# We generate base64 strings that exceed this limit.
# A base64 string of length N encodes roughly N * 3/4 raw bytes.
# To get a base64 string > 65536 chars, we need raw bytes > 65536 * 3/4 = 49152.
# We generate raw byte counts from 49153 to 65536 to ensure the base64 output
# exceeds 65536 characters.
st_oversized_byte_count = st.integers(min_value=49153, max_value=65536)


# ---------------------------------------------------------------------------
# Property 20: WebSocket message size enforcement
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 20: WebSocket message size enforcement
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    csrf_token=st_csrf_token,
    raw_byte_count=st_oversized_byte_count,
)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_websocket_message_size_enforcement(user_id, fw_id, csrf_token, raw_byte_count):
    """For any incoming WebSocket message larger than 64 KB (65536 bytes),
    the relay SHALL reject the message and close the connection.

    The MAX_WS_MESSAGE_SIZE check is on the raw base64 string length.
    We generate byte payloads whose base64 encoding exceeds 65536 characters,
    send them via the 'input' event, and verify that an error event is emitted
    with code 'MSG_TOO_LARGE' and the connection is closed.

    **Validates: Requirements 12.2**
    """
    import base64
    from hypothesis import assume
    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    # Generate raw bytes and base64-encode them
    raw_bytes = b'\x41' * raw_byte_count  # 'A' repeated
    encoded_data = base64.b64encode(raw_bytes).decode('ascii')

    # Ensure the base64 string actually exceeds the 64 KB limit
    assume(len(encoded_data) > 65536)

    app, sio = _make_app()

    # Mock firewall registry
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Mock SSH session
    mock_channel = MagicMock()
    mock_channel.closed = True
    mock_channel.recv_ready.return_value = False
    mock_channel.exit_status_ready.return_value = True

    mock_session = MagicMock()
    mock_session.session_id = "size-enforcement-session"
    mock_session.channel = mock_channel
    mock_session.reader_running = False
    mock_session.ws_sid = None

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session

    # Use a fresh RateLimiter per example to avoid cross-example rate limiting
    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = csrf_token

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": csrf_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert client.is_connected(namespace="/terminal"), (
            "Client must be connected before sending oversized input"
        )

        # Send the oversized base64 string via the input event
        client.emit("input", {"data": encoded_data}, namespace="/terminal")

        # The server emits an error event and then calls disconnect().
        # Inspect the queued events directly from the client's queue.
        queued = [
            pkt for pkt in client.queue
            if pkt.get("namespace") == "/terminal"
        ]

        # Find error events with MSG_TOO_LARGE code
        error_events = [
            msg for msg in queued
            if msg.get("name") == "error"
            and msg["args"][0].get("code") == "MSG_TOO_LARGE"
        ]

        assert len(error_events) >= 1, (
            f"Expected an 'error' event with code 'MSG_TOO_LARGE' for oversized "
            f"message ({len(encoded_data)} bytes > 65536), but got queued events: {queued}"
        )

        # Verify the error message is descriptive
        error_payload = error_events[0]["args"][0]
        assert "message" in error_payload, (
            "Error event should contain a 'message' field"
        )

        # Verify the connection was closed by the server
        assert not client.is_connected(namespace="/terminal"), (
            f"Connection should be closed after receiving oversized message "
            f"({len(encoded_data)} bytes > 65536)"
        )

        # Verify the data was NOT written to the SSH channel
        mock_mgr.write.assert_not_called()

# ---------------------------------------------------------------------------
# Strategies for Property 15
# ---------------------------------------------------------------------------

# Strategy for SSH passwords — uses uppercase + special chars to avoid
# collisions with fw_id (which uses lowercase + digits).
st_ssh_password = st.text(
    alphabet=st.sampled_from("ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*"),
    min_size=6,
    max_size=64,
)

# Strategy for SSH private keys — uses a PEM-like format with uppercase body
# to avoid substring collisions with fw_id/fw_name/fw_host.
st_ssh_private_key = st.text(
    alphabet=st.sampled_from("ABCDEFGHIJKLMNOPQRSTUVWXYZ+/="),
    min_size=10,
    max_size=100,
).map(lambda s: f"-----BEGIN RSA PRIVATE KEY-----\n{s}\n-----END RSA PRIVATE KEY-----")


# ---------------------------------------------------------------------------
# Property 15: Credentials never appear in WebSocket messages
# ---------------------------------------------------------------------------


def _payload_contains_credential(payload, credential: str) -> bool:
    """Recursively check if any value in a payload dict/list/str contains the credential."""
    if not credential:
        return False
    if isinstance(payload, str):
        return credential in payload
    if isinstance(payload, bytes):
        return credential.encode() in payload
    if isinstance(payload, dict):
        return any(_payload_contains_credential(v, credential) for v in payload.values())
    if isinstance(payload, (list, tuple)):
        return any(_payload_contains_credential(item, credential) for item in payload)
    # For other types (int, bool, None), convert to string and check
    return credential in str(payload)


# Feature: ssh-web-terminal, Property 15: Credentials never appear in WebSocket messages
@given(
    user_id=st_user_id,
    fw_id=st_fw_id,
    csrf_token=st_csrf_token,
    ssh_password=st_ssh_password,
    ssh_private_key=st_ssh_private_key,
)
@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_credentials_never_in_websocket_messages(
    user_id, fw_id, csrf_token, ssh_password, ssh_private_key
):
    """For any SSH terminal session, no SocketIO event payload (output, error,
    connected, info) SHALL contain the SSH password, private key content, or
    encryption key material from the Settings store.

    The test:
    1. Generates random SSH credentials (password, private_key)
    2. Connects to the terminal namespace with a mocked SSHSessionManager
    3. Collects all emitted SocketIO events (connected, output, error, info)
    4. Verifies none of the event payloads contain the SSH password or private key

    **Validates: Requirements 9.1, 9.2**
    """
    from hypothesis import assume
    from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter

    # Ensure credentials are not substrings of values that legitimately
    # appear in event payloads (fw_name, fw_host, session_id).
    fw_name = f"fw-{fw_id}"
    fw_host = f"{fw_id}.example.com"
    test_session_id = "cred-test-session"
    assume(ssh_password not in fw_name)
    assume(ssh_password not in fw_host)
    assume(ssh_password not in test_session_id)
    assume(ssh_private_key not in fw_name)
    assume(ssh_private_key not in fw_host)
    assume(ssh_private_key not in test_session_id)

    app, sio = _make_app()

    # Mock firewall registry
    mock_registry = app.config["firewall_registry"]
    mock_fw = MagicMock()
    mock_fw.name = f"fw-{fw_id}"
    mock_fw.host = f"{fw_id}.example.com"
    mock_registry.get_firewall.return_value = mock_fw

    # Mock SSH session with a channel that is already closed to prevent
    # the background reader thread from blocking.
    mock_channel = MagicMock()
    mock_channel.closed = True
    mock_channel.recv_ready.return_value = False
    mock_channel.exit_status_ready.return_value = True

    mock_session = MagicMock()
    mock_session.session_id = "cred-test-session"
    mock_session.channel = mock_channel
    mock_session.reader_running = False
    mock_session.ws_sid = None
    # Attach the credentials to the mock session object to ensure they exist
    # in the server-side context but should NOT leak to the client
    mock_session.ssh_password = ssh_password
    mock_session.ssh_private_key = ssh_private_key

    mock_mgr = MagicMock()
    mock_mgr.create_session.return_value = mock_session
    mock_mgr.get_session.return_value = mock_session
    mock_mgr.get_persistent_session.return_value = None

    with patch("dcm_pfsense_apt_manager.web.terminal_routes._session_manager", mock_mgr), \
         patch("dcm_pfsense_apt_manager.web.terminal_routes._rate_limiter", RateLimiter()):
        flask_test_client = app.test_client()

        with flask_test_client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["csrf_token"] = csrf_token

        client = sio.test_client(
            app,
            namespace="/terminal",
            auth={
                "csrf_token": csrf_token,
                "fw_id": fw_id,
                "session_mode": "new",
            },
            flask_test_client=flask_test_client,
        )

        assert client.is_connected(namespace="/terminal"), (
            "Client must be connected to inspect emitted events"
        )

        # Collect all received events from the client
        received = client.get_received(namespace="/terminal")

        # Verify we actually received some events to inspect
        assert len(received) >= 1, (
            "Expected at least one event (e.g., 'connected') but received none"
        )

        # Check every received event payload for credential leakage
        for event in received:
            event_name = event.get("name", "unknown")
            event_args = event.get("args", [])

            for arg in event_args:
                # Check for SSH password in the payload
                assert not _payload_contains_credential(arg, ssh_password), (
                    f"SSH password leaked in '{event_name}' event payload! "
                    f"password={ssh_password!r}, payload={arg!r}"
                )

                # Check for SSH private key in the payload
                assert not _payload_contains_credential(arg, ssh_private_key), (
                    f"SSH private key leaked in '{event_name}' event payload! "
                    f"private_key={ssh_private_key!r}, payload={arg!r}"
                )

        # Also check the raw queue for any events that may have been
        # queued after get_received (e.g., error events from reader thread)
        queued = [
            pkt for pkt in client.queue
            if pkt.get("namespace") == "/terminal"
        ]

        for event in queued:
            event_name = event.get("name", "unknown")
            event_args = event.get("args", [])

            for arg in event_args:
                assert not _payload_contains_credential(arg, ssh_password), (
                    f"SSH password leaked in queued '{event_name}' event! "
                    f"password={ssh_password!r}, payload={arg!r}"
                )

                assert not _payload_contains_credential(arg, ssh_private_key), (
                    f"SSH private key leaked in queued '{event_name}' event! "
                    f"private_key={ssh_private_key!r}, payload={arg!r}"
                )


