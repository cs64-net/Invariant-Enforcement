"""User Management routes Blueprint for DCM PFSense APT Manager.

Provides CRUD endpoints for user account management. All routes require
admin role — read_only users receive a 403 Forbidden response.
"""

from flask import Blueprint, current_app, jsonify, request, session

from dcm_pfsense_apt_manager.web.auth_helpers import (
    login_required,
    role_required,
    log_auth_event,
)

user_mgmt_bp = Blueprint('user_mgmt', __name__, url_prefix='/users')


@user_mgmt_bp.before_request
@login_required
def require_admin():
    """Require admin role for all user management routes."""
    if session.get('role') != 'admin':
        return jsonify({"error": "Forbidden"}), 403


@user_mgmt_bp.route('/', methods=['GET'])
def list_users():
    """Return JSON list of all users (no password hashes)."""
    user_store = current_app.config['user_store']
    users = user_store.list_users()
    return jsonify({"users": users})


@user_mgmt_bp.route('/', methods=['POST'])
def create_user():
    """Create a new user. Returns JSON."""
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    role = data.get('role', 'admin')

    if not username:
        return jsonify({"error": "Username is required"}), 400

    user_store = current_app.config['user_store']

    try:
        user_store.create_user(username, password, role=role)
    except ValueError as exc:
        msg = str(exc)
        if "already exists" in msg.lower():
            return jsonify({"error": msg}), 409
        return jsonify({"error": msg}), 400

    log_auth_event(
        'user_management',
        session.get('username', 'unknown'),
        details={"action": "create", "target_username": username},
    )

    return jsonify({"success": True, "username": username}), 201


@user_mgmt_bp.route('/<username>', methods=['PUT'])
def update_user(username):
    """Update user role/password. Returns JSON."""
    data = request.get_json(silent=True) or {}
    role = data.get('role')
    password = data.get('password')

    user_store = current_app.config['user_store']

    if user_store.get_user(username) is None:
        return jsonify({"error": "User not found"}), 404

    try:
        user_store.update_user(username, role=role, password=password)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    log_auth_event(
        'user_management',
        session.get('username', 'unknown'),
        details={"action": "update", "target_username": username},
    )

    return jsonify({"success": True, "username": username})


@user_mgmt_bp.route('/<username>', methods=['DELETE'])
def delete_user(username):
    """Delete a user. Prevents deletion of the last admin."""
    user_store = current_app.config['user_store']

    if user_store.get_user(username) is None:
        return jsonify({"error": "User not found"}), 404

    try:
        user_store.delete_user(username)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    log_auth_event(
        'user_management',
        session.get('username', 'unknown'),
        details={"action": "delete", "target_username": username},
    )

    return jsonify({"success": True, "username": username})
