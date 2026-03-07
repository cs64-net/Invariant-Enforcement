"""
Task routes Blueprint for DCM PFSense APT Manager.

NEW Blueprint — provides endpoints for querying task status, listing tasks,
viewing queue statistics, and retrieving per-firewall task history.

These endpoints allow the frontend to poll for the result of non-blocking
operations submitted via the other Blueprints.
"""

from flask import Blueprint, current_app, request, jsonify
import logging

task_bp = Blueprint('tasks', __name__)
logger = logging.getLogger(__name__)


@task_bp.before_request
def require_auth():
    """Require authentication for all task routes."""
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


# ============================================
# Single Task Status
# ============================================

@task_bp.route('/api/tasks/<task_id>', methods=['GET'])
def get_task_status(task_id):
    """Return task status, progress, and result for a given task_id."""
    task_queue = current_app.config['task_queue']
    task = task_queue.get_task(task_id)

    if task is None:
        return jsonify({'error': 'task_not_found'}), 404

    return jsonify(task.to_dict())


# ============================================
# List Tasks (with optional filters)
# ============================================

@task_bp.route('/api/tasks', methods=['GET'])
def list_tasks():
    """List tasks with optional query-param filters and pagination.

    Query params: status, firewall_id, task_type, page (default 1),
    per_page (default 50, max 200).
    """
    from dcm_pfsense_apt_manager.core.task_queue import TaskStatus, TaskType

    task_queue = current_app.config['task_queue']

    # Parse optional filters
    status_param = request.args.get('status')
    fw_param = request.args.get('firewall_id')
    type_param = request.args.get('task_type')

    status_filter = None
    if status_param:
        try:
            status_filter = TaskStatus(status_param)
        except ValueError:
            return jsonify({'error': f'Invalid status: {status_param}'}), 400

    type_filter = None
    if type_param:
        try:
            type_filter = TaskType(type_param)
        except ValueError:
            return jsonify({'error': f'Invalid task_type: {type_param}'}), 400

    page = max(1, request.args.get('page', 1, type=int))
    per_page = min(200, max(1, request.args.get('per_page', 50, type=int)))

    tasks, total = task_queue.list_tasks(
        status=status_filter,
        firewall_id=fw_param,
        task_type=type_filter,
        page=page,
        per_page=per_page,
    )

    return jsonify({
        'tasks': [t.to_dict() for t in tasks],
        'count': len(tasks),
        'total': total,
        'page': page,
        'per_page': per_page,
        'pages': (total + per_page - 1) // per_page if per_page else 1,
    })


# ============================================
# Firewall Name Lookup
# ============================================

@task_bp.route('/api/firewalls/names', methods=['GET'])
def get_firewall_names():
    """Return a mapping of firewall IDs to display names."""
    from dcm_pfsense_apt_manager.web.app import firewall_registry
    firewalls = firewall_registry.list_firewalls()
    return jsonify({fw.id: fw.name for fw in firewalls})


# ============================================
# Queue / Executor Statistics
# ============================================

@task_bp.route('/api/tasks/stats', methods=['GET'])
def get_queue_stats():
    """Return queue depth, active workers, completed/failed counts."""
    task_queue = current_app.config['task_queue']
    stats = task_queue.get_stats()

    # Augment with executor info when available
    task_executor = current_app.config.get('task_executor')
    active_workers = 0
    if task_executor is not None:
        active_workers = task_executor.get_active_count()

    return jsonify({
        'pending': stats.get('pending', 0),
        'in_progress': stats.get('in_progress', 0),
        'completed': stats.get('completed', 0),
        'failed': stats.get('failed', 0),
        'cancelled': stats.get('cancelled', 0),
        'queue_depth': stats.get('pending', 0),
        'active_workers': active_workers,
    })


# ============================================
# Per-Firewall Task History
# ============================================

@task_bp.route('/api/fw/<fw_id>/tasks', methods=['GET'])
def get_firewall_tasks(fw_id):
    """Return task history for a specific firewall, with optional filters and pagination."""
    from dcm_pfsense_apt_manager.core.task_queue import TaskStatus, TaskType

    task_queue = current_app.config['task_queue']

    status_param = request.args.get('status')
    type_param = request.args.get('task_type')

    status_filter = None
    if status_param:
        try:
            status_filter = TaskStatus(status_param)
        except ValueError:
            return jsonify({'error': f'Invalid status: {status_param}'}), 400

    type_filter = None
    if type_param:
        try:
            type_filter = TaskType(type_param)
        except ValueError:
            return jsonify({'error': f'Invalid task_type: {type_param}'}), 400

    page = max(1, request.args.get('page', 1, type=int))
    per_page = min(200, max(1, request.args.get('per_page', 50, type=int)))

    tasks, total = task_queue.list_tasks(
        status=status_filter,
        firewall_id=fw_id,
        task_type=type_filter,
        page=page,
        per_page=per_page,
    )

    return jsonify({
        'tasks': [t.to_dict() for t in tasks],
        'count': len(tasks),
        'total': total,
        'page': page,
        'per_page': per_page,
        'pages': (total + per_page - 1) // per_page if per_page else 1,
        'firewall_id': fw_id,
    })


# ============================================
# Clear All Tasks
# ============================================

@task_bp.route('/api/tasks/clear', methods=['DELETE'])
def clear_all_tasks():
    """Remove all tasks from the queue and log."""
    task_queue = current_app.config['task_queue']
    count = task_queue.clear_all()
    return jsonify({'success': True, 'cleared': count})


@task_bp.route('/api/tasks/clear-health-checks', methods=['DELETE'])
def clear_health_check_tasks():
    """Remove all health_check tasks from the queue."""
    from dcm_pfsense_apt_manager.core.task_queue import TaskType
    task_queue = current_app.config['task_queue']
    count = task_queue.clear_by_type(TaskType.HEALTH_CHECK)
    return jsonify({'success': True, 'cleared': count})


# ============================================
# Cancel a Task
# ============================================

@task_bp.route('/api/tasks/<task_id>/cancel', methods=['POST'])
def cancel_task(task_id):
    """Cancel a PENDING or IN_PROGRESS task."""
    task_queue = current_app.config['task_queue']
    task = task_queue.get_task(task_id)

    if task is None:
        return jsonify({'error': 'task_not_found'}), 404

    success = task_queue.cancel_task(task_id)
    if not success:
        return jsonify({'error': 'Only pending or in-progress tasks can be cancelled', 'current_status': task.status.value}), 409

    return jsonify({'success': True, 'task_id': task_id, 'status': 'cancelled'})


# ============================================
# Concurrency Settings
# ============================================

@task_bp.route('/api/settings/concurrency', methods=['GET'])
def get_concurrency_settings():
    """Return current concurrency settings."""
    from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager

    settings_manager = current_app.config.get('settings_manager')
    if settings_manager is None:
        return jsonify({'error': 'Settings manager not available'}), 500

    try:
        settings = settings_manager.load_settings()
        return jsonify({
            'max_workers': settings.max_workers,
            'max_queue_size': settings.max_queue_size,
            'task_timeout': settings.task_timeout,
            'max_task_history': settings.max_task_history,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@task_bp.route('/api/settings/concurrency', methods=['POST'])
def update_concurrency_settings():
    """Update concurrency settings and live-resize the executor pool."""
    from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager

    settings_manager = current_app.config.get('settings_manager')
    if settings_manager is None:
        return jsonify({'error': 'Settings manager not available'}), 500

    data = request.get_json(silent=True) or {}
    errors = []

    max_workers = data.get('max_workers')
    max_queue_size = data.get('max_queue_size')
    task_timeout = data.get('task_timeout')
    max_task_history = data.get('max_task_history')

    # Validate
    if max_workers is not None:
        try:
            max_workers = int(max_workers)
            if not (1 <= max_workers <= 32):
                errors.append('max_workers must be between 1 and 32')
        except (ValueError, TypeError):
            errors.append('max_workers must be an integer')

    if max_queue_size is not None:
        try:
            max_queue_size = int(max_queue_size)
            if not (10 <= max_queue_size <= 1000):
                errors.append('max_queue_size must be between 10 and 1000')
        except (ValueError, TypeError):
            errors.append('max_queue_size must be an integer')

    if task_timeout is not None:
        try:
            task_timeout = int(task_timeout)
            if not (30 <= task_timeout <= 3600):
                errors.append('task_timeout must be between 30 and 3600')
        except (ValueError, TypeError):
            errors.append('task_timeout must be an integer')

    if max_task_history is not None:
        try:
            max_task_history = int(max_task_history)
            if not (100 <= max_task_history <= 10000):
                errors.append('max_task_history must be between 100 and 10000')
        except (ValueError, TypeError):
            errors.append('max_task_history must be an integer')

    if errors:
        return jsonify({'error': '; '.join(errors)}), 400

    try:
        settings = settings_manager.load_settings()

        if max_workers is not None:
            settings.max_workers = max_workers
        if max_queue_size is not None:
            settings.max_queue_size = max_queue_size
        if task_timeout is not None:
            settings.task_timeout = task_timeout
        if max_task_history is not None:
            settings.max_task_history = max_task_history

        settings_manager.save_settings(settings)

        # Live-resize executor pool
        task_executor = current_app.config.get('task_executor')
        if task_executor and max_workers is not None:
            task_executor.resize_pool(max_workers)

        # Update queue max_size
        task_queue = current_app.config.get('task_queue')
        if task_queue and max_queue_size is not None:
            task_queue._max_size = max_queue_size

        # Update queue max_history
        if task_queue and max_task_history is not None:
            task_queue.max_history = max_task_history

        # Update executor timeout
        if task_executor and task_timeout is not None:
            task_executor._task_timeout = task_timeout

        return jsonify({
            'success': True,
            'max_workers': settings.max_workers,
            'max_queue_size': settings.max_queue_size,
            'task_timeout': settings.task_timeout,
            'max_task_history': settings.max_task_history,
        })
    except Exception as e:
        logger.error("Failed to update concurrency settings: %s", e)
        return jsonify({'error': str(e)}), 500
