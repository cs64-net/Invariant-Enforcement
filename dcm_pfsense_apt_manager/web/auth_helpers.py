"""Authentication helper decorators and utilities."""

import functools
import json
import os
from datetime import datetime, timezone

from flask import session, redirect, url_for, request, jsonify


def login_required(f):
    """Redirect to login if no valid session."""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('user_id'):
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated_function


def role_required(role):
    """Return 403 if session user doesn't have the required role.

    For an "admin" role requirement, users with "read_only" role get 403.
    """
    def decorator(f):
        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            user_role = session.get('role')
            if user_role != role:
                return jsonify({"error": "Forbidden"}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def get_current_user():
    """Return the current user record from session, or None."""
    username = session.get('username')
    role = session.get('role')
    if username is None or role is None:
        return None
    return {'username': username, 'role': role}


def log_auth_event(event_type, username, details=None):
    """Append an auth event to the activity log as NDJSON.

    event_types: user_login, user_login_failed, user_logout,
                 user_password_change, user_management
    """
    config_dir = 'config'
    os.makedirs(config_dir, exist_ok=True)

    severity = 'info'
    if event_type == 'user_login_failed':
        severity = 'warning'

    source_ip = None
    try:
        source_ip = request.remote_addr
    except RuntimeError:
        # Outside of request context
        pass

    entry = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'event_type': event_type,
        'username': username,
        'source_ip': source_ip,
        'details': details,
        'severity': severity,
    }

    log_path = os.path.join(config_dir, 'auth_events.log')
    with open(log_path, 'a') as f:
        f.write(json.dumps(entry) + '\n')
