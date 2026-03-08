"""
Terminal routes for the SSH Web Terminal feature.

Provides:
- TerminalNamespace: Flask-SocketIO namespace handling /terminal WebSocket events
- fw_terminal_bp: Blueprint with REST route for the pop-out terminal page

SocketIO events handled:
- connect: authenticate, validate CSRF, rate-limit, create/attach SSH session
- input: relay base64-decoded terminal input to SSH channel
- resize: update SSH channel PTY size
- disconnect: detach WebSocket, destroy session if not keep_alive

Background reader thread per session emits 'output' events with base64-encoded
SSH channel data.
"""

import base64
import logging
import re
import secrets
import threading
from typing import Optional

from flask import Blueprint, render_template, request, session, url_for
from flask_socketio import Namespace, emit, disconnect

from dcm_pfsense_apt_manager.core.rate_limiter import RateLimiter
from dcm_pfsense_apt_manager.core.ssh_client import SSHConnectionError
from dcm_pfsense_apt_manager.web.auth_helpers import login_required

logger = logging.getLogger(__name__)

# Blueprint for the REST terminal page route
fw_terminal_bp = Blueprint('fw_terminal', __name__)

# Module-level singletons — initialised by register_terminal(app, socketio)
_session_manager = None
_rate_limiter = RateLimiter()

# Maximum allowed WebSocket message size in bytes (64 KB)
MAX_WS_MESSAGE_SIZE = 64 * 1024

# Dangerous terminal control sequences to reject (Req 12.3)
# These patterns match known escape sequences that can exploit terminal emulators
_DANGEROUS_SEQUENCES = re.compile(
    rb'(\x1b\].*\x07'           # OSC sequences (can set window title to execute commands)
    rb'|\x1b\].*\x1b\\'        # OSC with ST terminator
    rb'|\x1bP.*\x1b\\'         # DCS (Device Control String)
    rb'|\x1b\^.*\x1b\\'        # PM (Privacy Message)
    rb'|\x1b_.*\x1b\\)',        # APC (Application Program Command)
    re.DOTALL,
)


def _get_session_manager():
    """Lazy accessor for the SSHSessionManager singleton."""
    global _session_manager
    if _session_manager is None:
        from flask import current_app
        registry = current_app.config['firewall_registry']
        from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager
        _session_manager = SSHSessionManager(registry)
    return _session_manager


def _validate_csrf_token(token: Optional[str]) -> bool:
    """Validate the CSRF token from the SocketIO auth payload.

    The token must match the one stored in the Flask session.
    """
    if not token:
        return False
    expected = session.get('csrf_token')
    if not expected:
        return False
    return secrets.compare_digest(str(token), str(expected))


def _generate_csrf_token() -> str:
    """Generate and store a CSRF token in the Flask session if not present."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']



class TerminalNamespace(Namespace):
    """SocketIO namespace for SSH terminal relay on /terminal."""

    def on_connect(self, auth: dict = None):
        """Validate session, CSRF, rate limit, firewall access; create/attach SSH session.

        The client sends auth payload:
            {csrf_token, fw_id, session_mode, session_id (optional)}

        Returns False to reject the connection on any validation failure.
        """
        # --- 1. Session authentication (Req 8.1, 8.2) ---
        user_id = session.get('user_id')
        if not user_id:
            logger.warning("Terminal connect rejected: no user_id in session")
            return False

        if auth is None:
            auth = {}

        # --- 2. CSRF validation (Req 10.1) ---
        csrf_token = auth.get('csrf_token')
        if not _validate_csrf_token(csrf_token):
            logger.warning(
                "Terminal connect rejected: invalid CSRF token (user=%s)", user_id
            )
            return False

        fw_id = auth.get('fw_id')
        if not fw_id:
            logger.warning("Terminal connect rejected: no fw_id (user=%s)", user_id)
            return False

        # --- 3. Rate limiting (Req 11.1) ---
        rate_key = f"ws_connect:{user_id}:{fw_id}"
        allowed, retry_after = _rate_limiter.check(rate_key, max_requests=10, window_seconds=60)
        if not allowed:
            logger.warning(
                "Terminal connect rate-limited: user=%s fw=%s retry_after=%s",
                user_id, fw_id, retry_after,
            )
            emit('error', {
                'message': f'Rate limit exceeded. Retry after {retry_after} seconds.',
                'code': 'RATE_LIMITED',
            })
            return False

        # --- 4. Firewall access verification (Req 8.4) ---
        from flask import current_app
        registry = current_app.config['firewall_registry']
        firewall = registry.get_firewall(fw_id)
        if firewall is None:
            logger.warning(
                "Terminal connect rejected: firewall not found fw=%s user=%s",
                fw_id, user_id,
            )
            emit('error', {'message': 'Firewall not found', 'code': 'FW_NOT_FOUND'})
            return False

        # --- 5. Create or attach SSH session ---
        session_mode = auth.get('session_mode', 'new')
        session_id = auth.get('session_id')
        mgr = _get_session_manager()
        ws_sid = request.sid

        try:
            ssh_session = None
            info_message = None

            if session_id:
                # Pop-out reattach: attach to existing session by ID.
                # NEVER destroy the session here — just swap the websocket.
                ssh_session = mgr.get_session(session_id)
                if ssh_session is None:
                    emit('error', {'message': 'Session not found', 'code': 'SESSION_NOT_FOUND'})
                    return False
                # Swap websocket binding (old ws_sid is replaced, no detach/destroy)
                with mgr._lock:
                    ssh_session.ws_sid = ws_sid
                    ssh_session.last_activity = __import__('datetime').datetime.utcnow()
            elif session_mode == 'existing':
                # Try to reuse persistent session (Req 13.6)
                ssh_session = mgr.get_persistent_session(fw_id)
                if ssh_session is not None:
                    # Swap websocket binding directly — never detach persistent sessions
                    with mgr._lock:
                        ssh_session.ws_sid = ws_sid
                        ssh_session.last_activity = __import__('datetime').datetime.utcnow()
                    session_id = ssh_session.session_id
                else:
                    # Fallback: create new non-persistent session with info message
                    ssh_session = mgr.create_session(fw_id, user_id, force_keep_alive=False)
                    session_id = ssh_session.session_id
                    mgr.attach_websocket(session_id, ws_sid)
                    info_message = 'No existing session found. Created a new session.'
            else:
                # New session — always non-persistent so it never kills the persistent session
                ssh_session = mgr.create_session(fw_id, user_id, force_keep_alive=False)
                session_id = ssh_session.session_id
                mgr.attach_websocket(session_id, ws_sid)

        except SSHConnectionError as e:
            # Record SSH failure for rate limiting (Req 11.2)
            fail_key = f"ssh_fail:{user_id}:{fw_id}"
            _rate_limiter.record_failure(fail_key, max_failures=5, window_seconds=300)
            logger.error(
                "SSH connection failed for fw=%s user=%s: %s", fw_id, user_id, e
            )
            emit('error', {'message': str(e), 'code': 'SSH_ERROR'})
            return False
        except Exception as e:
            logger.exception(
                "Unexpected error creating SSH session for fw=%s user=%s", fw_id, user_id
            )
            emit('error', {'message': 'Failed to retrieve SSH credentials', 'code': 'INTERNAL_ERROR'})
            return False

        # Store session info on the SocketIO connection for later events
        session['_terminal_session_id'] = session_id
        session['_terminal_fw_id'] = fw_id
        # Track the session_mode so on_disconnect knows how to handle cleanup
        session['_terminal_session_mode'] = session_mode

        # Emit connected event (Req 13.2)
        emit('connected', {
            'session_id': session_id,
            'fw_name': firewall.name,
            'fw_host': firewall.host,
        })

        if info_message:
            emit('info', {'message': info_message})

        # Start background reader thread for SSH output
        self._start_output_reader(ssh_session, ws_sid)

        logger.info(
            "Terminal connected: user=%s fw=%s session=%s mode=%s",
            user_id, fw_id, session_id, session_mode,
        )

    def _check_session_valid(self) -> bool:
        """Check if the Flask session is still valid (user_id present).

        If the session has expired (user_id removed), emits a 'session_expired'
        event with a login URL and disconnects the WebSocket (Req 8.3).

        Returns True if the session is valid, False if expired.
        """
        user_id = session.get('user_id')
        if not user_id:
            logger.warning("Session expired during active terminal connection")
            try:
                login_url = url_for('login', _external=False)
            except Exception:
                login_url = '/login'
            emit('session_expired', {'login_url': login_url})
            disconnect()
            return False
        return True

    def on_input(self, data: dict):
        """Relay base64-decoded terminal input to SSH channel (Req 5.5).

        Payload: {data: "<base64>"}
        """
        # Check session validity (Req 8.3)
        if not self._check_session_valid():
            return

        session_id = session.get('_terminal_session_id')
        if not session_id:
            emit('error', {'message': 'No active session', 'code': 'NO_SESSION'})
            return

        raw_b64 = data.get('data', '') if isinstance(data, dict) else ''
        if not raw_b64:
            return

        # Validate message size (Req 12.2)
        if len(raw_b64) > MAX_WS_MESSAGE_SIZE:
            logger.warning("Input message too large (%d bytes), closing connection", len(raw_b64))
            emit('error', {'message': 'Message too large', 'code': 'MSG_TOO_LARGE'})
            disconnect()
            return

        try:
            raw_bytes = base64.b64decode(raw_b64)
        except Exception:
            logger.warning("Invalid base64 input data, closing connection")
            emit('error', {'message': 'Invalid input encoding', 'code': 'INVALID_DATA'})
            disconnect()
            return

        # Validate UTF-8 (Req 12.1)
        try:
            raw_bytes.decode('utf-8')
        except UnicodeDecodeError:
            logger.warning("Non-UTF-8 input data, closing connection")
            emit('error', {'message': 'Invalid UTF-8 data', 'code': 'INVALID_UTF8'})
            disconnect()
            return

        # Reject dangerous control sequences (Req 12.3)
        if _DANGEROUS_SEQUENCES.search(raw_bytes):
            logger.warning("Dangerous control sequence detected, closing connection")
            emit('error', {'message': 'Prohibited control sequence', 'code': 'DANGEROUS_INPUT'})
            disconnect()
            return

        mgr = _get_session_manager()
        try:
            mgr.write(session_id, raw_bytes)
        except ValueError:
            emit('error', {'message': 'Session not found', 'code': 'SESSION_NOT_FOUND'})
        except Exception as e:
            logger.error("Error writing to SSH channel: %s", e)
            emit('error', {'message': 'Write error', 'code': 'WRITE_ERROR'})

    def on_resize(self, data: dict):
        """Update SSH channel PTY size (Req 6.5).

        Payload: {rows: int, cols: int}
        """
        # Check session validity (Req 8.3)
        if not self._check_session_valid():
            return

        session_id = session.get('_terminal_session_id')
        if not session_id:
            return

        rows = data.get('rows', 0) if isinstance(data, dict) else 0
        cols = data.get('cols', 0) if isinstance(data, dict) else 0

        if not isinstance(rows, int) or not isinstance(cols, int):
            return
        if rows <= 0 or cols <= 0:
            return

        mgr = _get_session_manager()
        ssh_session = mgr.get_session(session_id)
        if ssh_session is None or ssh_session.channel is None:
            return

        try:
            ssh_session.channel.resize_pty(width=cols, height=rows)
        except Exception as e:
            logger.debug("Error resizing PTY: %s", e)

    def on_disconnect(self):
        """Detach WebSocket from session.

        Persistent sessions (keep_alive=True) are NEVER destroyed on disconnect.
        New sessions (keep_alive=False) are destroyed when the WebSocket disconnects.
        """
        session_id = session.get('_terminal_session_id')
        user_id = session.get('user_id')
        fw_id = session.get('_terminal_fw_id')

        if session_id:
            mgr = _get_session_manager()
            ssh_session = mgr.get_session(session_id)
            if ssh_session is not None:
                # Only clear ws_sid if it matches this connection
                # (another tab may have already taken over via pop-out)
                if ssh_session.ws_sid == request.sid:
                    with mgr._lock:
                        ssh_session.ws_sid = None
                    if not ssh_session.keep_alive:
                        mgr.destroy_session(session_id)
                        logger.info(
                            "Terminal disconnected and session destroyed: user=%s fw=%s session=%s",
                            user_id, fw_id, session_id,
                        )
                    else:
                        logger.info(
                            "Terminal disconnected, persistent session preserved: user=%s fw=%s session=%s",
                            user_id, fw_id, session_id,
                        )
                else:
                    logger.info(
                        "Terminal disconnected (session already moved to another tab): user=%s fw=%s session=%s",
                        user_id, fw_id, session_id,
                    )

        # Clean up session keys
        session.pop('_terminal_session_id', None)
        session.pop('_terminal_fw_id', None)
        session.pop('_terminal_session_mode', None)

    def on_pop_out(self, data: dict = None):
        """No-op — pop-out feature has been removed."""
        pass

    def _start_output_reader(self, ssh_session, ws_sid: str):
        """Start a background thread that reads SSH channel output and emits 'output' events.

        The reader dynamically reads ssh_session.ws_sid on each iteration so that
        when a session is reattached to a new WebSocket (e.g. "Use Existing Session"),
        output is routed to the current client without needing to restart the reader.

        Only one reader thread runs per session — reattach just swaps ws_sid.
        """
        # Skip if a reader is already running for this session
        if ssh_session.reader_running:
            return

        ssh_session.reader_running = True

        from flask import current_app
        socketio = current_app.config['socketio']
        session_id = ssh_session.session_id

        def _reader():
            channel = ssh_session.channel
            try:
                while not channel.closed:
                    if channel.recv_ready():
                        data = channel.recv(4096)
                        if not data:
                            break
                        encoded = base64.b64encode(data).decode('ascii')
                        # Read the current ws_sid — may change on reattach
                        current_ws_sid = ssh_session.ws_sid
                        if current_ws_sid is None:
                            # No WebSocket attached; discard output silently
                            continue
                        try:
                            socketio.emit(
                                'output',
                                {'data': encoded},
                                namespace='/terminal',
                                to=current_ws_sid,
                            )
                        except Exception:
                            logger.debug("Failed to emit output to %s", current_ws_sid)
                            # Don't break — ws_sid may change on reattach
                    elif channel.exit_status_ready():
                        break
                    else:
                        # Small sleep to avoid busy-waiting
                        import time
                        time.sleep(0.05)
            except Exception as e:
                logger.debug("Output reader error for session %s: %s", session_id, e)
            finally:
                ssh_session.reader_running = False
                # Notify client that the SSH connection ended
                current_ws_sid = ssh_session.ws_sid
                if current_ws_sid:
                    try:
                        socketio.emit(
                            'error',
                            {'message': 'Connection lost', 'code': 'CONNECTION_LOST'},
                            namespace='/terminal',
                            to=current_ws_sid,
                        )
                    except Exception:
                        pass

        thread = threading.Thread(
            target=_reader,
            daemon=True,
            name=f"ssh-reader-{session_id[:8]}",
        )
        thread.start()


# ============================================
# REST route for pop-out terminal page
# ============================================

@fw_terminal_bp.route('/fw/<fw_id>/terminal')
@login_required
def terminal_page(fw_id: str):
    """Serve the full-screen Terminal_Page HTML (Req 13.1).

    Accepts optional query params:
    - session_mode: 'new' or 'existing' (Req 13.3)
    - session_id: for pop-out reattach
    """
    from flask import current_app
    registry = current_app.config['firewall_registry']
    firewall = registry.get_firewall(fw_id)

    if firewall is None:
        from flask import abort
        abort(404)

    csrf_token = _generate_csrf_token()
    session_mode = request.args.get('session_mode', 'new')
    session_id = request.args.get('session_id', '')

    return render_template(
        'terminal.html',
        fw_id=fw_id,
        fw_name=firewall.name,
        fw_host=firewall.host,
        csrf_token=csrf_token,
        session_mode=session_mode,
        session_id=session_id,
    )


@fw_terminal_bp.route('/fw/<fw_id>/terminal/sessions')
@login_required
def terminal_sessions(fw_id: str):
    """Return active SSH terminal sessions for a firewall as JSON."""
    from flask import jsonify
    mgr = _get_session_manager()
    sessions = mgr.list_sessions(fw_id)
    return jsonify({'sessions': sessions})

@fw_terminal_bp.route('/fw/<fw_id>/terminal/persistent-status')
@login_required
def terminal_persistent_status(fw_id: str):
    """Return persistent SSH session status and ssh_keep_alive setting as JSON."""
    from flask import jsonify, current_app
    registry = current_app.config['firewall_registry']
    firewall = registry.get_firewall(fw_id)
    if firewall is None:
        return jsonify({'error': 'Firewall not found'}), 404

    # Get ssh_keep_alive setting
    try:
        from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager
        config_file = str(registry.get_config_file(fw_id))
        settings_mgr = SettingsManager(config_file)
        settings = settings_mgr.load_settings()
        ssh_keep_alive = settings.ssh_keep_alive
    except Exception:
        ssh_keep_alive = False

    mgr = _get_session_manager()
    status = mgr.get_persistent_session_status(fw_id)
    status['ssh_keep_alive'] = ssh_keep_alive
    return jsonify(status)


@fw_terminal_bp.route('/fw/<fw_id>/terminal/restart-persistent', methods=['POST'])
@login_required
def terminal_restart_persistent(fw_id: str):
    """Restart (or create) the persistent SSH session for a firewall."""
    from flask import jsonify, current_app, session as flask_session
    registry = current_app.config['firewall_registry']
    firewall = registry.get_firewall(fw_id)
    if firewall is None:
        return jsonify({'error': 'Firewall not found'}), 404

    user_id = flask_session.get('user_id', 'system')
    mgr = _get_session_manager()
    try:
        sess = mgr.ensure_persistent_session(fw_id, user_id)
        return jsonify({
            'success': True,
            'session_id': sess.session_id,
            'created_at': sess.created_at.isoformat(),
        })
    except Exception as e:
        logger.error("Failed to restart persistent session for fw=%s: %s", fw_id, e)
        return jsonify({'success': False, 'error': str(e)}), 500

