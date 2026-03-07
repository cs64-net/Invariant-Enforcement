"""Authentication routes Blueprint for DCM PFSense APT Manager.

Provides login, logout, and change-password endpoints with session-based
authentication. Credentials are verified against the UserStore instance
stored in ``current_app.config['user_store']``.
"""

import time
from collections import defaultdict
from threading import Lock

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from dcm_pfsense_apt_manager.web.auth_helpers import login_required, log_auth_event

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

# ── Rate limiter: max 5 failed attempts per IP within 300s window ──
_rate_lock = Lock()
_rate_attempts = defaultdict(list)  # ip -> [timestamp, ...]
RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW = 300  # seconds


def _is_rate_limited(ip):
    """Check if an IP has exceeded the login attempt limit."""
    now = time.time()
    with _rate_lock:
        # Prune old entries
        _rate_attempts[ip] = [t for t in _rate_attempts[ip] if now - t < RATE_LIMIT_WINDOW]
        return len(_rate_attempts[ip]) >= RATE_LIMIT_MAX


def _record_attempt(ip):
    """Record a failed login attempt for an IP."""
    with _rate_lock:
        now = time.time()
        _rate_attempts[ip] = [t for t in _rate_attempts[ip] if now - t < RATE_LIMIT_WINDOW]
        _rate_attempts[ip].append(now)


def _clear_attempts(ip):
    """Clear failed attempts on successful login."""
    with _rate_lock:
        _rate_attempts.pop(ip, None)


@auth_bp.route('/login', methods=['GET'])
def login_page():
    """Render the login page (public, no auth required)."""
    return render_template('login.html')


@auth_bp.route('/login', methods=['POST'])
def login():
    """Verify credentials, create session, return JSON."""
    client_ip = request.remote_addr or '0.0.0.0'

    # Rate limit check
    if _is_rate_limited(client_ip):
        log_auth_event('login_rate_limited', '', details=f'IP {client_ip} exceeded {RATE_LIMIT_MAX} attempts')
        return jsonify({
            'success': False,
            'message': f'Too many login attempts. Please wait {RATE_LIMIT_WINDOW // 60} minutes.',
        }), 429

    # Accept both JSON and form submissions
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form

    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    user_store = current_app.config['user_store']
    user = user_store.verify_password(username, password)

    if user is None:
        _record_attempt(client_ip)
        log_auth_event('user_login_failed', username)
        return jsonify({'success': False, 'message': 'Invalid credentials'}), 401

    # Successful login — clear rate limit for this IP
    _clear_attempts(client_ip)

    # Create session
    session['user_id'] = user['username']
    session['username'] = user['username']
    session['role'] = user['role']
    session['must_change_password'] = user['must_change_password']

    # Update last login timestamp
    user_store.update_last_login(username)

    log_auth_event('user_login', username)

    return jsonify({'success': True, 'redirect': '/'})


@auth_bp.route('/logout')
def logout():
    """Destroy session and redirect to login."""
    username = session.get('username', 'unknown')
    session.clear()
    log_auth_event('user_logout', username)
    return redirect(url_for('auth.login_page'))


@auth_bp.route('/change-password', methods=['POST'])
@login_required
def change_password():
    """Change the current user's password.

    Clears the ``must_change_password`` flag in both the session and the
    UserStore on success.
    """
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form

    new_password = data.get('new_password') or ''

    user_store = current_app.config['user_store']
    username = session['username']

    if not user_store.validate_password(new_password):
        return jsonify({
            'success': False,
            'message': 'Password must be at least 10 characters',
        }), 400

    user_store.update_user(username, password=new_password, must_change_password=False)
    session['must_change_password'] = False

    log_auth_event('user_password_change', username)

    return jsonify({'success': True, 'message': 'Password changed successfully'})
