"""
Activity Log routes Blueprint for DCM PFSense APT Manager.

Provides endpoints for querying aggregated activity logs across all
registered firewalls, with server-side filtering, pagination, and stats.
"""

from flask import Blueprint, request, jsonify
import logging

from dcm_pfsense_apt_manager.core.log_aggregator import LogAggregator

activity_log_bp = Blueprint('activity_logs', __name__)
logger = logging.getLogger(__name__)

VALID_EVENT_TYPES = ['change_detected', 'enforcement', 'error', 'baseline_update']
VALID_SEVERITIES = ['info', 'warning', 'critical']


@activity_log_bp.before_request
def require_auth():
    """Require authentication for all activity log routes."""
    from dcm_pfsense_apt_manager.web.app import users
    from werkzeug.security import check_password_hash

    auth_header = request.authorization
    if auth_header:
        username = auth_header.username
        password = auth_header.password
        if username in users and check_password_hash(users.get(username), password):
            return None  # Auth OK

    response = jsonify({'error': 'Unauthorized access'})
    response.status_code = 401
    response.headers['WWW-Authenticate'] = 'Basic realm="Login Required"'
    return response


@activity_log_bp.route('/api/activity-logs', methods=['GET'])
def get_activity_logs():
    """List aggregated activity logs with optional filters and pagination.

    Query params: page (default 1), per_page (default 50, max 200),
    firewall_id, event_type, severity, search.
    """
    from dcm_pfsense_apt_manager.web.app import firewall_registry

    # Parse and validate filters
    firewall_id = request.args.get('firewall_id')
    event_type = request.args.get('event_type')
    severity = request.args.get('severity')
    search = request.args.get('search')

    if event_type and event_type not in VALID_EVENT_TYPES:
        return jsonify({'error': f'Invalid event_type: {event_type}'}), 400

    if severity and severity not in VALID_SEVERITIES:
        return jsonify({'error': f'Invalid severity: {severity}'}), 400

    # Parse and clamp pagination params
    page = max(1, request.args.get('page', 1, type=int))
    per_page = min(200, max(1, request.args.get('per_page', 50, type=int)))

    aggregator = LogAggregator(firewall_registry)
    result = aggregator.get_logs(
        firewall_id=firewall_id,
        event_type=event_type,
        severity=severity,
        search=search,
        page=page,
        per_page=per_page,
    )

    return jsonify(result)


@activity_log_bp.route('/api/activity-logs/stats', methods=['GET'])
def get_activity_stats():
    """Return unfiltered event-type counts across all firewalls."""
    from dcm_pfsense_apt_manager.web.app import firewall_registry

    aggregator = LogAggregator(firewall_registry)
    stats = aggregator.get_stats()

    return jsonify(stats)
