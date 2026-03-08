"""
Health Check routes Blueprint for DCM PFSense APT Manager.

Provides endpoints for querying cached health check results (SSH and HTTP)
for individual firewalls and in bulk. Results are served from the
HealthCheckCache — no live network checks are triggered.
"""

from flask import Blueprint, jsonify, current_app, session, request, redirect, url_for
import logging

health_check_bp = Blueprint('health_checks', __name__)
logger = logging.getLogger(__name__)


@health_check_bp.before_request
def require_auth():
    """Require session authentication for all health check routes."""
    if not session.get('user_id'):
        if request.path.startswith('/api/') or request.is_json:
            return jsonify({'error': 'Unauthorized access'}), 401
        return redirect(url_for('auth.login'))


@health_check_bp.before_request
def require_auth():
    """Require session authentication for all health check routes."""
    from flask import session, redirect, url_for, request
    if not session.get('user_id'):
        if request.path.startswith('/api/') or request.is_json:
            return jsonify({'error': 'Unauthorized access'}), 401
        return redirect(url_for('auth.login'))


@health_check_bp.route('/api/health-checks', methods=['GET'])
def get_all_health_checks():
    """Return cached health check results for all registered firewalls.

    Response shape:
        {"firewalls": {<fw_id>: {fw_id, ssh: {...}, http: {...}}, ...}}
    """
    cache = current_app.config['health_check_cache']
    return jsonify({"firewalls": cache.to_bulk_api_response()})


@health_check_bp.route('/api/health-checks/<fw_id>', methods=['GET'])
def get_firewall_health_checks(fw_id):
    """Return cached health check results for a single firewall.

    Returns 404 if the firewall ID is not in the registry.
    Returns pending status if the firewall is registered but has no cached results yet.
    """
    registry = current_app.config['firewall_registry']

    # Check if the firewall exists in the registry
    if registry.get_firewall(fw_id) is None:
        return jsonify({"success": False, "error": "Firewall not found"}), 404

    cache = current_app.config['health_check_cache']
    return jsonify(cache.to_api_response(fw_id))
