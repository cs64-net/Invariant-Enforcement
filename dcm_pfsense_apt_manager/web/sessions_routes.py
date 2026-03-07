"""
Sessions routes Blueprint for DCM PFSense APT Manager.

Extracted from app.py — contains live sessions, session history, kick/block,
monitor settings, session notifications, and session audit endpoints.

All routes preserve their original URL paths, HTTP methods, response formats,
and status codes.
"""

from flask import Blueprint, request, jsonify
import logging

sessions_bp = Blueprint('sessions', __name__)
logger = logging.getLogger(__name__)

# Session blocklist constants (used by kick/block routes)
# These reference the same pfctl table used by the blocklist manager
BLOCKLIST_TABLE = 'dcm_blocklist'
BLOCKLIST_FILE = '/root/dcm_blocklist.conf'


@sessions_bp.before_request
def require_auth():
    """Require authentication for all sessions routes."""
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


def _get_deps():
    """Lazy import to avoid circular imports."""
    from dcm_pfsense_apt_manager.web.app import (
        get_settings, get_ssh_client,
        DEFAULT_CONFIG_DIR, DEFAULT_CONFIG_FILE, firewall_registry,
        load_sessions_history, save_sessions_history,
        _get_sessions_history_file, _get_sessions_audit_file,
    )
    from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager
    return locals()


# ============================================
# Live Sessions
# ============================================

@sessions_bp.route('/api/hardening/sessions/live')
def get_live_sessions():
    """Get current active sessions from cached sessions_history.json.

    Primarily reads from sessions_history.json cache.
    If cache is empty or stale (>30 seconds old), falls back to making SSH connection.
    Does NOT auto-add new IPs to known_ips list (manual only).
    TTY classification - ttyv* -> Console, ttyu* -> Serial, pts* -> SSH.
    """
    from datetime import datetime, timedelta
    import json
    import time

    try:
        deps = _get_deps()
        get_settings = deps['get_settings']
        get_ssh_client = deps['get_ssh_client']
        load_sessions_history = deps['load_sessions_history']
        save_sessions_history = deps['save_sessions_history']

        settings = get_settings()
        tool_ip = getattr(settings, 'session_monitor_exclude_ip', '') or ''

        history = load_sessions_history()
        current_sessions = history.get('current_sessions', {})

        cache_timestamp = current_sessions.get('timestamp', '')
        cache_is_fresh = False
        if cache_timestamp:
            try:
                cache_time = datetime.fromisoformat(cache_timestamp)
                cache_age = (datetime.utcnow() - cache_time).total_seconds()
                cache_is_fresh = cache_age < 30
            except:
                pass

        ssh_sessions = current_sessions.get('ssh', [])
        web_sessions = current_sessions.get('web', [])

        if (not ssh_sessions and not web_sessions) or not cache_is_fresh:
            ssh_client = None
            try:
                ssh_client = get_ssh_client()

                ssh_stdout, _, _ = ssh_client.execute_command('who 2>/dev/null || echo ""')
                ssh_sessions = []

                ssh_ips = {}
                try:
                    ss_output, _, _ = ssh_client.execute_command('ss -tnp 2>/dev/null | grep sshd || echo ""')
                    if ss_output:
                        for line in ss_output.strip().split('\n'):
                            if 'sshd' in line and ':22' in line:
                                parts = line.split()
                                if len(parts) >= 5:
                                    remote = parts[4] if len(parts) > 4 else ''
                                    if ':' in remote:
                                        ip = remote.rsplit(':', 1)[0]
                                        if ip and ip != '127.0.0.1':
                                            ssh_ips[ip] = True
                except:
                    pass

                if not ssh_ips:
                    try:
                        netstat_output, _, _ = ssh_client.execute_command('netstat -tnp 2>/dev/null | grep sshd || echo ""')
                        if netstat_output:
                            for line in netstat_output.strip().split('\n'):
                                if 'sshd' in line and ':22' in line:
                                    parts = line.split()
                                    if len(parts) >= 5:
                                        remote = parts[4] if len(parts) > 4 else ''
                                        if ':' in remote:
                                            ip = remote.rsplit(':', 1)[0]
                                            if ip and ip != '127.0.0.1':
                                                ssh_ips[ip] = True
                    except:
                        pass

                if ssh_stdout and ssh_stdout.strip():
                    for line in ssh_stdout.strip().split('\n'):
                        if line.strip():
                            from_ip = ''
                            if '(' in line and ')' in line:
                                from_ip = line[line.rfind('(')+1:line.rfind(')')]

                            if not from_ip and ssh_ips:
                                from_ip = list(ssh_ips.keys())[0] if ssh_ips else ''

                            parts = line.split()
                            if len(parts) >= 2:
                                user = parts[0]
                                tty = parts[1]
                                login_time = ' '.join(parts[2:4]) if len(parts) >= 4 else (parts[2] if len(parts) > 2 else '')

                                session_source = 'SSH'
                                if tty.startswith('ttyv'):
                                    session_source = 'Console'
                                elif tty.startswith('ttyu'):
                                    session_source = 'Serial'

                                ssh_sessions.append({
                                    'user': user,
                                    'tty': tty,
                                    'login_time': login_time,
                                    'from_ip': from_ip,
                                    'source': session_source,
                                    'is_tool': from_ip == tool_ip if tool_ip and from_ip else False
                                })

                web_stdout, _, _ = ssh_client.execute_command(
                    'sockstat -4 -c 2>/dev/null | grep -E ":(80|443) " | grep -v LISTEN || echo ""'
                )
                web_sessions = []
                seen_ips = set()
                if web_stdout and web_stdout.strip():
                    for line in web_stdout.strip().split('\n'):
                        if line.strip() and ':' in line:
                            parts = line.split()
                            if len(parts) >= 7:
                                foreign = parts[6] if len(parts) > 6 else ''
                                if ':' in foreign:
                                    ip = foreign.rsplit(':', 1)[0]
                                    port = foreign.rsplit(':', 1)[1] if ':' in foreign else ''
                                    if ip and ip not in seen_ips:
                                        seen_ips.add(ip)
                                        web_sessions.append({
                                            'user': parts[0],
                                            'ip': ip,
                                            'port': port,
                                            'status': 'Connected',
                                            'is_tool': ip == tool_ip if tool_ip else False
                                        })

                current_sessions = {
                    'ssh': ssh_sessions,
                    'web': web_sessions,
                    'timestamp': datetime.utcnow().isoformat()
                }
                history['current_sessions'] = current_sessions
                save_sessions_history(history)

            except Exception as e:
                logging.error(f"Fallback SSH query failed: {e}", exc_info=True)
                ssh_sessions = current_sessions.get('ssh', [])
                web_sessions = current_sessions.get('web', [])
            finally:
                if ssh_client:
                    try:
                        ssh_client.disconnect()
                    except:
                        pass

        known_ips = set(history.get('known_ips', []))
        blocked_ips = set(history.get('blocked_ips', []))

        new_sessions = []
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        for sess in ssh_sessions:
            ip = sess.get('from_ip', '')
            source = sess.get('source', 'SSH')
            if ip and source == 'SSH' and ip not in known_ips and ip != tool_ip:
                new_sessions.append({
                    'type': 'SSH',
                    'ip': ip,
                    'user': sess.get('user', ''),
                    'timestamp': timestamp
                })
                if {'ip': ip, 'user': sess.get('user', ''), 'tty': sess.get('tty', ''), 'login_time': sess.get('login_time', ''), 'detected_at': timestamp} not in history['ssh']:
                    history['ssh'].append({
                        'ip': ip,
                        'user': sess.get('user', ''),
                        'tty': sess.get('tty', ''),
                        'login_time': sess.get('login_time', ''),
                        'detected_at': timestamp
                    })

        for sess in web_sessions:
            ip = sess.get('ip', '')
            if ip and ip not in known_ips and ip != tool_ip:
                new_sessions.append({
                    'type': 'Web',
                    'ip': ip,
                    'user': sess.get('user', ''),
                    'timestamp': timestamp
                })
                if {'ip': ip, 'user': sess.get('user', ''), 'detected_at': timestamp} not in history['web']:
                    history['web'].append({
                        'ip': ip,
                        'user': sess.get('user', ''),
                        'detected_at': timestamp
                    })

        save_sessions_history(history)

        return jsonify({
            'success': True,
            'ssh_sessions': ssh_sessions,
            'web_sessions': web_sessions,
            'new_sessions': new_sessions,
            'has_new': len(new_sessions) > 0,
            'tool_ip': tool_ip,
            'blocked_ips': list(blocked_ips),
            'timestamp': timestamp,
            'cached': not cache_is_fresh
        })

    except Exception as e:
        logging.error(f"Error in get_live_sessions: {e}", exc_info=True)
        try:
            deps = _get_deps()
            history = deps['load_sessions_history']()
            current_sessions = history.get('current_sessions', {})
            return jsonify({
                'success': True,
                'ssh_sessions': current_sessions.get('ssh', []),
                'web_sessions': current_sessions.get('web', []),
                'new_sessions': [],
                'has_new': False,
                'tool_ip': '',
                'blocked_ips': history.get('blocked_ips', []),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'cached': True,
                'error': 'Using cached data due to connection error'
            })
        except:
            return jsonify({'success': False, 'error': str(e)})


# ============================================
# Session History
# ============================================

@sessions_bp.route('/api/hardening/sessions/history')
def get_sessions_history():
    """Get session history."""
    try:
        deps = _get_deps()
        history = deps['load_sessions_history']()

        ssh_history = list(reversed(history.get('ssh', [])))[:100]
        web_history = list(reversed(history.get('web', [])))[:100]

        return jsonify({
            'success': True,
            'ssh_history': ssh_history,
            'web_history': web_history,
            'known_ips': history.get('known_ips', []),
            'blocked_ips': history.get('blocked_ips', [])
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@sessions_bp.route('/api/hardening/sessions/clear-history', methods=['POST'])
def clear_sessions_history():
    """Clear session history and known IPs (preserves blocked IPs)."""
    try:
        deps = _get_deps()
        history = deps['load_sessions_history']()
        blocked_ips = history.get('blocked_ips', [])
        deps['save_sessions_history']({'ssh': [], 'web': [], 'known_ips': [], 'blocked_ips': blocked_ips})
        return jsonify({'success': True, 'message': 'History cleared (blocked IPs preserved)'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@sessions_bp.route('/api/hardening/sessions/add-known-ip', methods=['POST'])
def add_known_ip():
    """Add an IP to known IPs list (won't trigger alerts)."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP required'})

        deps = _get_deps()
        history = deps['load_sessions_history']()
        known_ips = set(history.get('known_ips', []))
        known_ips.add(ip)
        history['known_ips'] = list(known_ips)
        deps['save_sessions_history'](history)

        return jsonify({'success': True, 'message': f'Added {ip} to known IPs'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@sessions_bp.route('/api/hardening/sessions/remove-known-ip', methods=['POST'])
def remove_known_ip():
    """Remove an IP from known IPs list."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP required'})

        deps = _get_deps()
        history = deps['load_sessions_history']()
        known_ips = set(history.get('known_ips', []))
        known_ips.discard(ip)
        history['known_ips'] = list(known_ips)
        deps['save_sessions_history'](history)

        return jsonify({'success': True, 'message': f'Removed {ip} from known IPs'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Kick / Block Sessions
# ============================================

@sessions_bp.route('/api/hardening/sessions/kick', methods=['POST'])
def kick_session():
    """Attempt to terminate a session with optional permanent block."""
    try:
        session_type = request.json.get('type', '').lower()
        ip = request.json.get('ip', '').strip()
        tty = request.json.get('tty', '').strip()
        block_permanently = request.json.get('block', False)

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        output_lines = []

        if session_type == 'ssh' and tty:
            output_lines.append(f'=== TERMINATING SSH SESSION ===')
            output_lines.append(f'Target: TTY {tty}, IP: {ip or "local"}')
            output_lines.append('')

            output_lines.append('Step 1: Finding SSH process...')
            stdout, _, _ = ssh_client.execute_command(f'ps aux | grep -E "sshd.*{tty}" | grep -v grep')
            if stdout.strip():
                output_lines.append(f'  Found: {stdout.strip()[:80]}')

                for line in stdout.strip().split('\n'):
                    parts = line.split()
                    if len(parts) > 1:
                        pid = parts[1]
                        output_lines.append(f'  Sending SIGKILL to PID {pid}...')
                        ssh_client.execute_command(f'kill -9 {pid} 2>/dev/null')
                        output_lines.append(f'  ✓ Kill signal sent')
            else:
                output_lines.append('  Session process not found (may have already ended)')

            if ip:
                output_lines.append('')
                output_lines.append('Step 2: Killing network states...')
                stdout, stderr, _ = ssh_client.execute_command(f'pfctl -k {ip} 2>&1')
                output_lines.append(f'  $ pfctl -k {ip}')
                output_lines.append(f'  → {stdout or stderr or "done"}')

        elif session_type == 'web' and ip:
            output_lines.append(f'=== TERMINATING WEB SESSION ===')
            output_lines.append(f'Target IP: {ip}')
            output_lines.append('')
            output_lines.append('⚠️ Note: pfctl -k kills ALL states from this IP (SSH + Web)')
            output_lines.append('')

            output_lines.append('Step 1: Killing all network states from IP...')
            stdout, stderr, _ = ssh_client.execute_command(f'pfctl -k {ip} 2>&1')
            output_lines.append(f'  $ pfctl -k {ip}')
            output_lines.append(f'  → {stdout or stderr or "done"}')

            output_lines.append('')
            output_lines.append('Step 2: Checking remaining connections...')
            stdout, _, _ = ssh_client.execute_command(f'sockstat -4 -c | grep {ip}')
            if stdout.strip():
                output_lines.append(f'  Still connected: {stdout.strip()[:100]}')
            else:
                output_lines.append('  ✓ No active connections from this IP')
        else:
            output_lines.append('Invalid session type or missing parameters')

        if block_permanently and ip:
            output_lines.append('')
            output_lines.append('=== PERMANENT BLOCK ===')
            output_lines.append(f'Adding {ip} to blocked IPs list...')

            load_sessions_history = deps['load_sessions_history']
            save_sessions_history = deps['save_sessions_history']
            history = load_sessions_history()
            blocked_ips = set(history.get('blocked_ips', []))
            blocked_ips.add(ip)
            history['blocked_ips'] = list(blocked_ips)
            save_sessions_history(history)
            output_lines.append(f'  ✓ Added to blocked IPs list')

            stdout, stderr, _ = ssh_client.execute_command(f'pfctl -t {BLOCKLIST_TABLE} -T add {ip} 2>&1')
            output_lines.append(f'  $ pfctl -t {BLOCKLIST_TABLE} -T add {ip}')
            output_lines.append(f'  → {stdout or stderr or "done"}')

            ssh_client.execute_command(f'touch {BLOCKLIST_FILE}')
            ssh_client.execute_command(f'grep -qx "{ip}" {BLOCKLIST_FILE} || echo "{ip}" >> {BLOCKLIST_FILE}')
            output_lines.append(f'  ✓ Added to persistent blocklist file')

        ssh_client.disconnect()

        output_lines.append('')
        output_lines.append('=== COMPLETE ===')

        return jsonify({
            'success': True,
            'message': 'Session terminated' + (' and IP blocked' if block_permanently else ''),
            'output': '\n'.join(output_lines),
            'blocked': block_permanently
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@sessions_bp.route('/api/hardening/sessions/block-ip', methods=['POST'])
def block_session_ip():
    """Permanently block an IP from sessions.

    Checks enforcement settings before executing pfctl commands.
    Always tracks blocked IPs in history regardless of enforcement.
    Only executes pfctl commands when enforcement is enabled.
    """
    try:
        ip = request.json.get('ip', '').strip()
        session_type = request.json.get('type', '').lower()
        if not ip:
            return jsonify({'success': False, 'error': 'IP required'})

        deps = _get_deps()
        settings = deps['get_settings']()
        output_lines = []

        output_lines.append(f'=== BLOCKING IP: {ip} ===')
        output_lines.append(f'Session type: {session_type or "unspecified"}')
        output_lines.append('')

        load_sessions_history = deps['load_sessions_history']
        save_sessions_history = deps['save_sessions_history']
        history = load_sessions_history()
        blocked_ips = set(history.get('blocked_ips', []))
        blocked_ips.add(ip)
        history['blocked_ips'] = list(blocked_ips)
        save_sessions_history(history)
        output_lines.append('Step 1: Added to blocked IPs list ✓')

        enforce_ssh = getattr(settings, 'session_enforce_ssh', False)
        enforce_web = getattr(settings, 'session_enforce_web', False)
        full_lockdown = getattr(settings, 'session_full_lockdown', False)

        should_enforce = (
            (session_type == 'ssh' and enforce_ssh) or
            (session_type == 'web' and enforce_web) or
            full_lockdown
        )

        if should_enforce:
            ssh_client = deps['get_ssh_client']()

            output_lines.append('')
            output_lines.append('Step 2: Killing existing connections...')
            stdout, stderr, _ = ssh_client.execute_command(f'pfctl -k {ip} 2>&1')
            output_lines.append(f'  $ pfctl -k {ip}')
            output_lines.append(f'  → {stdout or stderr or "done"}')

            output_lines.append('')
            output_lines.append('Step 3: Adding to kernel blocklist...')
            stdout, stderr, _ = ssh_client.execute_command(f'pfctl -t {BLOCKLIST_TABLE} -T add {ip} 2>&1')
            output_lines.append(f'  $ pfctl -t {BLOCKLIST_TABLE} -T add {ip}')
            output_lines.append(f'  → {stdout or stderr or "done"}')

            output_lines.append('')
            output_lines.append('Step 4: Verifying blocklist entry...')
            verify_stdout, _, _ = ssh_client.execute_command(f'pfctl -t {BLOCKLIST_TABLE} -T show | grep {ip}')
            if ip in (verify_stdout or ''):
                output_lines.append(f'  ✓ Verified: {ip} is in blocklist')
            else:
                output_lines.append(f'  ⚠ Warning: Could not verify {ip} in blocklist')

            ssh_client.execute_command(f'touch {BLOCKLIST_FILE}')
            ssh_client.execute_command(f'grep -qx "{ip}" {BLOCKLIST_FILE} || echo "{ip}" >> {BLOCKLIST_FILE}')
            output_lines.append('Step 5: Added to persistent blocklist file ✓')

            if full_lockdown:
                output_lines.append('')
                output_lines.append('Step 6: Full Lockdown Mode - Adding to hardening blocklist...')
                stdout, stderr, _ = ssh_client.execute_command(f'pfctl -t hardening_blocklist -T add {ip} 2>&1')
                output_lines.append(f'  $ pfctl -t hardening_blocklist -T add {ip}')
                output_lines.append(f'  → {stdout or stderr or "done"}')

            ssh_client.disconnect()

            output_lines.append('')
            output_lines.append('=== IP BLOCKED (ENFORCED) ===')
        else:
            output_lines.append('')
            output_lines.append(f'⚠ Enforcement disabled for {session_type or "this"} session type')
            output_lines.append('IP tracked but not blocked at firewall level')
            output_lines.append('')
            output_lines.append('To enable enforcement:')
            output_lines.append('  - Go to Dashboard → Active Sessions Monitor')
            output_lines.append('  - Enable SSH/Web enforcement or Full Lockdown Mode')
            output_lines.append('')
            output_lines.append('=== IP TRACKED (NOT ENFORCED) ===')

        return jsonify({
            'success': True,
            'enforced': should_enforce,
            'message': f'IP {ip} blocked' + (' (enforced)' if should_enforce else ' (tracked only)'),
            'output': '\n'.join(output_lines)
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@sessions_bp.route('/api/hardening/sessions/unblock-ip', methods=['POST'])
def unblock_session_ip():
    """Remove an IP from the blocked list."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP required'})

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        output_lines = []

        output_lines.append(f'=== UNBLOCKING IP: {ip} ===')
        output_lines.append('')

        load_sessions_history = deps['load_sessions_history']
        save_sessions_history = deps['save_sessions_history']
        history = load_sessions_history()
        blocked_ips = set(history.get('blocked_ips', []))
        blocked_ips.discard(ip)
        history['blocked_ips'] = list(blocked_ips)
        save_sessions_history(history)
        output_lines.append('Step 1: Removed from blocked IPs list ✓')

        output_lines.append('')
        output_lines.append('Step 2: Removing from kernel blocklist...')
        stdout, stderr, _ = ssh_client.execute_command(f'pfctl -t {BLOCKLIST_TABLE} -T delete {ip} 2>&1')
        output_lines.append(f'  $ pfctl -t {BLOCKLIST_TABLE} -T delete {ip}')
        output_lines.append(f'  → {stdout or stderr or "done"}')

        output_lines.append('')
        output_lines.append('Step 3: Removing from persistent blocklist file...')
        escaped_ip = ip.replace('.', '\\.').replace('/', '\\/')
        ssh_client.execute_command(f'sed -i "" "/{escaped_ip}/d" {BLOCKLIST_FILE}')
        output_lines.append('  ✓ Removed from persistent blocklist file')

        ssh_client.disconnect()

        output_lines.append('')
        output_lines.append('=== IP UNBLOCKED ===')

        return jsonify({
            'success': True,
            'message': f'IP {ip} unblocked',
            'output': '\n'.join(output_lines)
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Session Monitor Settings
# ============================================

@sessions_bp.route('/api/hardening/sessions/settings', methods=['GET', 'POST'])
def session_monitor_settings():
    """Get or update session monitoring settings."""
    try:
        from flask import g
        deps = _get_deps()
        firewall_registry = deps['firewall_registry']
        DEFAULT_CONFIG_FILE = deps['DEFAULT_CONFIG_FILE']
        SettingsManager = deps['SettingsManager']

        if hasattr(g, 'fw_id') and g.fw_id:
            config_file = firewall_registry.get_config_file(g.fw_id)
        else:
            config_file = DEFAULT_CONFIG_FILE
        settings_manager = SettingsManager(str(config_file))
        settings = settings_manager.load_settings()

        if request.method == 'POST':
            data = request.json or {}

            was_enabled = getattr(settings, 'session_monitor_enabled', False)

            settings.session_monitor_enabled = data.get('enabled', False)
            settings.session_monitor_frequency = int(data.get('frequency', 60))
            settings.session_monitor_exclude_ip = data.get('exclude_ip', '').strip()
            settings.session_monitor_sound = data.get('sound_enabled', True)
            settings.session_monitor_notifications = data.get('notifications_enabled', True)

            settings.trusted_ips = data.get('trusted_ips', '').strip()

            settings.session_enforce_ssh = data.get('enforce_ssh', False)
            settings.session_enforce_web = data.get('enforce_web', False)
            settings.session_full_lockdown = data.get('full_lockdown', False)

            settings_manager.save_settings(settings)

            return jsonify({'success': True, 'message': 'Settings saved'})
        else:
            return jsonify({
                'success': True,
                'enabled': getattr(settings, 'session_monitor_enabled', False),
                'frequency': getattr(settings, 'session_monitor_frequency', 60),
                'exclude_ip': getattr(settings, 'session_monitor_exclude_ip', ''),
                'sound_enabled': getattr(settings, 'session_monitor_sound', True),
                'notifications_enabled': getattr(settings, 'session_monitor_notifications', True),
                'trusted_ips': getattr(settings, 'trusted_ips', ''),
                'enforce_ssh': getattr(settings, 'session_enforce_ssh', False),
                'enforce_web': getattr(settings, 'session_enforce_web', False),
                'full_lockdown': getattr(settings, 'session_full_lockdown', False)
            })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Session API Routes (Dashboard)
# ============================================

@sessions_bp.route('/api/sessions/current', methods=['GET'])
def get_current_sessions():
    """Get current active sessions from cached data."""
    try:
        import json
        deps = _get_deps()
        history_file = deps['_get_sessions_history_file']()

        ssh_sessions = []
        web_sessions = []

        if history_file.exists():
            try:
                with open(history_file, 'r') as f:
                    history = json.load(f)

                    if 'current_sessions' in history:
                        current = history['current_sessions']
                        ssh_sessions = current.get('ssh', [])
                        web_sessions = current.get('web', [])
            except Exception as e:
                logger.warning(f"Could not load session history: {e}")

        return jsonify({
            'success': True,
            'ssh_sessions': ssh_sessions,
            'web_sessions': web_sessions
        })
    except Exception as e:
        logger.error(f"Error getting current sessions: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


@sessions_bp.route('/api/sessions/notifications', methods=['GET'])
def get_session_notifications():
    """Get pending session notifications for the dashboard."""
    try:
        import json
        deps = _get_deps()
        history_file = deps['_get_sessions_history_file']()

        notifications = []

        if history_file.exists():
            try:
                with open(history_file, 'r') as f:
                    history = json.load(f)

                    if 'current_sessions' in history:
                        current = history['current_sessions']
                        settings = deps['get_settings']()

                        trusted_ips_str = getattr(settings, 'trusted_ips', '') or ''
                        trusted_ips_str = trusted_ips_str.replace('\r\n', '\n').replace('\r', '\n')
                        trusted_ips = [ip.strip() for ip in trusted_ips_str.split('\n') if ip.strip()]

                        tool_ip = getattr(settings, 'session_monitor_exclude_ip', '') or ''

                        for session in current.get('ssh', []):
                            from_ip = session.get('from_ip', '')
                            if from_ip and from_ip != tool_ip and from_ip not in trusted_ips:
                                notifications.append({
                                    'type': 'ssh_session',
                                    'session': session,
                                    'sound': 'NewSSH.mp3'
                                })

                        for session in current.get('web', []):
                            from_ip = session.get('ip', '')
                            if from_ip and from_ip != tool_ip and from_ip not in trusted_ips:
                                notifications.append({
                                    'type': 'web_session',
                                    'session': session,
                                    'sound': 'NewWebSession.mp3'
                                })
            except Exception as e:
                logger.warning(f"Could not load session history: {e}")

        return jsonify({
            'success': True,
            'notifications': notifications
        })
    except Exception as e:
        logger.error(f"Error getting session notifications: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


@sessions_bp.route('/api/sessions/history', methods=['GET'])
def get_sessions_history_api():
    """Get session history from sessions_history.json."""
    try:
        import json
        deps = _get_deps()
        history_file = deps['_get_sessions_history_file']()

        ssh_history = []
        web_history = []

        if history_file.exists():
            try:
                with open(history_file, 'r') as f:
                    history = json.load(f)
                    ssh_history = history.get('ssh', [])
                    web_history = history.get('web', [])
            except Exception as e:
                logger.warning(f"Could not load session history: {e}")

        return jsonify({
            'success': True,
            'ssh_history': ssh_history,
            'web_history': web_history
        })
    except Exception as e:
        logger.error(f"Error getting session history: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


@sessions_bp.route('/api/sessions/kick', methods=['POST'])
def kick_session_api():
    """Kick an SSH session. Wrapper around /api/hardening/sessions/kick for dashboard use."""
    try:
        data = request.get_json()
        session_type = data.get('type', 'ssh').lower()
        ip = data.get('ip', '').strip()
        tty = data.get('tty', '').strip()

        if not ip:
            return jsonify({'success': False, 'error': 'IP address required'}), 400

        # Call the hardening endpoint
        return kick_session()

    except Exception as e:
        logger.error(f"Error kicking session: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


@sessions_bp.route('/api/sessions/audit', methods=['GET'])
def get_sessions_audit():
    """Get session audit log with optional filtering."""
    try:
        import json
        from pathlib import Path

        session_type = request.args.get('session_type', '').lower()
        ip_filter = request.args.get('ip', '').strip()
        limit = int(request.args.get('limit', 500))
        offset = int(request.args.get('offset', 0))

        deps = _get_deps()
        audit_log_file = deps['_get_sessions_audit_file']()
        audit_log = []

        if audit_log_file.exists():
            try:
                with open(audit_log_file, 'r') as f:
                    audit_log = json.load(f)
            except:
                pass

        if session_type:
            audit_log = [entry for entry in audit_log if entry.get('type') == session_type]

        if ip_filter:
            audit_log = [entry for entry in audit_log if entry.get('ip') == ip_filter]

        audit_log.sort(key=lambda x: x.get('timestamp', ''), reverse=True)

        total_count = len(audit_log)
        paginated_log = audit_log[offset:offset + limit]

        return jsonify({
            'success': True,
            'total_count': total_count,
            'offset': offset,
            'limit': limit,
            'entries': paginated_log
        })

    except Exception as e:
        logger.error(f"Error retrieving session audit log: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Session Audit Page (Legacy Redirect)
# ============================================

@sessions_bp.route('/sessions-audit')
def sessions_audit_page():
    """Legacy session audit route."""
    from flask import redirect, url_for
    deps = _get_deps()
    firewall_registry = deps['firewall_registry']
    firewalls = firewall_registry.list_firewalls()
    if len(firewalls) == 1:
        return redirect(url_for('fw.fw_sessions_audit_page', fw_id=firewalls[0].id))
    return redirect(url_for('firewalls_page'))
