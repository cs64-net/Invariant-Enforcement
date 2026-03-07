"""
Hardening routes Blueprint for DCM PFSense APT Manager.

Extracted from app.py — contains SSH checks, pfctl rules/status/toggle,
DNS, NTP, users, crontab, firewall baselines, PHP baselines, hidden rules
detection, whitelist CRUD, and related hardening endpoints.

All routes preserve their original URL paths, HTTP methods, response formats,
and status codes.
"""

from flask import Blueprint, request, jsonify, render_template, Response
import logging

hardening_bp = Blueprint('hardening', __name__)
logger = logging.getLogger(__name__)

# Whitelist constants (moved from app.py)
WHITELIST_FILE = '/root/dcm_mgmt_whitelist.conf'
WHITELIST_ANCHOR = 'dcm_mgmt_whitelist'
WHITELIST_TABLE = 'dcm_whitelist'


@hardening_bp.before_request
def require_auth():
    """Require session authentication for all hardening routes."""
    from flask import session, redirect, url_for
    if not session.get('user_id'):
        if request.path.startswith('/api/') or request.is_json:
            return jsonify({'error': 'Unauthorized access'}), 401
        return redirect(url_for('auth.login'))


def _get_deps():
    """Lazy import to avoid circular imports."""
    from dcm_pfsense_apt_manager.web.app import (
        get_settings, get_ssh_client, parse_pfsense_config,
        DEFAULT_CONFIG_DIR, DEFAULT_CONFIG_FILE, firewall_registry,
    )
    from dcm_pfsense_apt_manager.core.pfsense_client import PFSenseClient
    return locals()


# ============================================
# Hardening Page
# ============================================

@hardening_bp.route('/hardening')
def hardening_page():
    """APT Hardening checks and guidance page."""
    return render_template('hardening.html')


# ============================================
# ============================================
# SSH / System Checks
# ============================================

@hardening_bp.route('/api/hardening/check-ssh-status')
def check_ssh_status():
    """Check if SSH is enabled on PFSense."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        system = config.get('system', {})
        ssh_enabled = system.get('enablesshd') is not None or system.get('ssh', {}).get('enable') is not None
        ssh_port = system.get('ssh', {}).get('port', '22') or '22'

        return jsonify({
            'success': True,
            'enabled': ssh_enabled,
            'port': ssh_port
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-gui-settings')
def check_gui_settings():
    """Check GUI protocol and port settings."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        system = config.get('system', {})
        webgui = system.get('webgui', {})

        protocol = webgui.get('protocol', 'https')
        port = webgui.get('port', '443' if protocol == 'https' else '80')

        return jsonify({
            'success': True,
            'https': protocol == 'https',
            'port': port,
            'protocol': protocol
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-antilockout')
def check_antilockout():
    """Check if anti-lockout rule is enabled."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        system = config.get('system', {})
        webgui = system.get('webgui', {})
        antilockout_disabled = webgui.get('noantilockout') is not None

        return jsonify({
            'success': True,
            'enabled': not antilockout_disabled
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-users')
def check_users():
    """Get list of user accounts."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        system = config.get('system', {})
        users_data = system.get('user', [])

        if not isinstance(users_data, list):
            users_data = [users_data] if users_data else []

        user_list = []
        for user in users_data:
            if isinstance(user, dict):
                api_keys = 0
                if 'authorizedkeys' in user and user['authorizedkeys']:
                    api_keys = len(user['authorizedkeys'].split('\n')) if isinstance(user['authorizedkeys'], str) else 1

                certs = 0
                if 'cert' in user:
                    cert_data = user['cert']
                    if isinstance(cert_data, list):
                        certs = len(cert_data)
                    elif cert_data:
                        certs = 1

                user_list.append({
                    'username': user.get('name', 'unknown'),
                    'full_name': user.get('descr', ''),
                    'groups': user.get('groupname', ''),
                    'api_keys': api_keys,
                    'certificates': certs,
                    'disabled': user.get('disabled') is not None
                })

        return jsonify({
            'success': True,
            'users': user_list
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-console-menu')
def check_console_menu():
    """Check if console menu is disabled."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        system = config.get('system', {})
        disabled = system.get('disableconsolemenu') is not None

        return jsonify({
            'success': True,
            'disabled': disabled
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-console-password')
def check_console_password():
    """Check if console is password protected."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        system = config.get('system', {})
        protected = system.get('disableconsolemenu') is not None

        return jsonify({
            'success': True,
            'protected': protected
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-ssh-keys')
def check_ssh_keys():
    """Check for SSH authorized keys (potential backdoors)."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, stderr, exit_code = ssh_client.execute_command('cat /root/.ssh/authorized_keys 2>/dev/null || echo "No authorized_keys file found"')
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': stdout or stderr or 'No output'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/remove-ssh-keys', methods=['POST'])
def remove_ssh_keys():
    """Remove all SSH authorized keys."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        commands = [
            'rm -rf /root/.ssh',
            'mkdir -p /root/.ssh',
            'chmod 700 /root/.ssh'
        ]

        output_lines = []
        for cmd in commands:
            stdout, stderr, exit_code = ssh_client.execute_command(cmd)
            output_lines.append(f"$ {cmd}")
            if stdout:
                output_lines.append(stdout)
            if stderr:
                output_lines.append(stderr)

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': '\n'.join(output_lines)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-crontab')
def check_crontab():
    """Check crontab for suspicious entries."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, stderr, exit_code = ssh_client.execute_command('cat /etc/crontab 2>/dev/null; echo "---"; crontab -l 2>/dev/null || echo "No user crontab"')
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': stdout or stderr or 'No output'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/change-root-password', methods=['POST'])
def change_root_password():
    """Change the root password."""
    try:
        new_password = request.json.get('password', '')
        if not new_password or len(new_password) < 8:
            return jsonify({'success': False, 'error': 'Password must be at least 8 characters'})

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        cmd = f'echo "{new_password}\n{new_password}" | passwd root'
        stdout, stderr, exit_code = ssh_client.execute_command(cmd)
        ssh_client.disconnect()

        return jsonify({
            'success': exit_code == 0,
            'output': 'Password changed' if exit_code == 0 else stderr
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-sshd-config')
def check_sshd_config():
    """Get SSHD configuration."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, stderr, exit_code = ssh_client.execute_command('cat /etc/ssh/sshd_config 2>/dev/null || echo "Could not read sshd_config"')
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': stdout or stderr or 'No output'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# pfctl Routes
# ============================================

@hardening_bp.route('/api/hardening/pfctl-rules')
def pfctl_rules():
    """Get pfctl rules."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, stderr, exit_code = ssh_client.execute_command('pfctl -sr 2>/dev/null')
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': stdout or stderr or 'No rules found'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/pfctl-anchors')
def pfctl_anchors():
    """Get pfctl anchor rules."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, stderr, exit_code = ssh_client.execute_command("pfctl -a '*' -sr 2>/dev/null")
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': stdout or stderr or 'No anchor rules found'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/pfctl-states')
def pfctl_states():
    """Get pfctl states."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, stderr, exit_code = ssh_client.execute_command('pfctl -ss 2>/dev/null | head -100')
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': stdout or stderr or 'No states found'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/pfctl/status', methods=['GET'])
def pfctl_status():
    """Check whether pfctl (packet filter) is enabled or disabled on the firewall."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        ssh_client.ensure_connected()

        stdout, stderr, exit_code = ssh_client.execute_command('pfctl -s info', cmd_timeout=10)

        if exit_code != 0:
            return jsonify({'success': False, 'error': f'pfctl command failed: {stderr.strip()}'})

        enabled = None
        for line in stdout.splitlines():
            stripped = line.strip().lower()
            if stripped.startswith('status:'):
                if 'enabled' in stripped:
                    enabled = True
                elif 'disabled' in stripped:
                    enabled = False
                break

        if enabled is None:
            return jsonify({'success': False, 'error': 'Could not parse pfctl status from output'})

        return jsonify({
            'success': True,
            'enabled': enabled,
            'status': 'enabled' if enabled else 'disabled'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/pfctl/toggle', methods=['POST'])
def pfctl_toggle():
    """Enable or disable pfctl on the firewall."""
    try:
        data = request.get_json() or {}
        action = data.get('action')

        if action not in ('enable', 'disable'):
            return jsonify({'success': False, 'error': 'action must be "enable" or "disable"'}), 400

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        ssh_client.ensure_connected()

        settings = deps['get_settings']()
        use_sudo = settings.ssh_sudo_enabled

        cmd = 'pfctl -e' if action == 'enable' else 'pfctl -d'

        stdout, stderr, exit_code = ssh_client.execute_command(cmd, cmd_timeout=10)
        combined = (stdout + stderr).lower()

        if exit_code != 0 and 'already' not in combined and 'not running' not in combined and use_sudo:
            stdout, stderr, exit_code = ssh_client.execute_command(f'sudo {cmd}', cmd_timeout=10)
            combined = (stdout + stderr).lower()

        if exit_code == 0 or 'already' in combined or 'not running' in combined:
            return jsonify({
                'success': True,
                'action': action,
                'message': f'Packet filter {action}d successfully',
                'output': (stdout + stderr).strip()
            })

        return jsonify({
            'success': False,
            'error': f'pfctl {action} failed (exit {exit_code}): {stderr.strip()}'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# DNS / NTP / Web Redirect / Aliases / WAN
# ============================================

@hardening_bp.route('/api/hardening/check-dns-service')
def check_dns_service():
    """Check if DNS service is enabled."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        unbound = config.get('unbound', {})
        dnsmasq = config.get('dnsmasq', {})
        dns_enabled = unbound.get('enable') is not None or dnsmasq.get('enable') is not None

        return jsonify({
            'success': True,
            'enabled': dns_enabled
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-ntp-service')
def check_ntp_service():
    """Check if NTP server is enabled."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        ntpd = config.get('ntpd', {})
        ntp_enabled = ntpd.get('enable') is not None

        return jsonify({
            'success': True,
            'enabled': ntp_enabled
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-web-redirect')
def check_web_redirect():
    """Check if web redirect is enabled."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        system = config.get('system', {})
        webgui = system.get('webgui', {})
        redirect_disabled = webgui.get('disablehttpredirect') is not None

        return jsonify({
            'success': True,
            'enabled': not redirect_disabled
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-aliases')
def check_aliases():
    """Get firewall aliases."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        aliases_section = config.get('aliases', {})
        aliases_data = aliases_section.get('alias', [])

        if not isinstance(aliases_data, list):
            aliases_data = [aliases_data] if aliases_data else []

        aliases = []
        for alias in aliases_data:
            if isinstance(alias, dict):
                content = alias.get('address', '') or alias.get('url', '')
                if isinstance(content, str) and len(content) > 100:
                    content = content[:100] + '...'

                aliases.append({
                    'name': alias.get('name', 'unknown'),
                    'type': alias.get('type', 'unknown'),
                    'content': content,
                    'description': alias.get('descr', '')
                })

        return jsonify({
            'success': True,
            'aliases': aliases
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-wan-access')
def check_wan_access():
    """Check for WAN access rules that might expose management interfaces."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        filter_section = config.get('filter', {})
        rules = filter_section.get('rule', [])

        if not isinstance(rules, list):
            rules = [rules] if rules else []

        wan_rules = []
        warning = None

        for rule in rules:
            if isinstance(rule, dict):
                interface = rule.get('interface', '')
                if interface.lower() == 'wan':
                    dest_port = rule.get('destination', {}).get('port', '')
                    protocol = rule.get('protocol', 'any')
                    action = rule.get('type', 'pass')

                    if dest_port in ['22', '80', '443', '8080'] and action == 'pass':
                        warning = f"Potential management access on WAN (port {dest_port})"

                    wan_rules.append({
                        'action': action,
                        'protocol': protocol,
                        'source': rule.get('source', {}).get('any', 'specific'),
                        'destination': rule.get('destination', {}),
                        'port': dest_port,
                        'description': rule.get('descr', '')
                    })

        output_lines = []
        for r in wan_rules:
            output_lines.append(f"{r['action'].upper()} {r['protocol']} from {r['source']} to port {r['port']} - {r['description']}")

        return jsonify({
            'success': True,
            'output': '\n'.join(output_lines) if output_lines else 'No WAN rules found',
            'warning': warning,
            'rules': wan_rules
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/active-sessions')
def check_active_sessions():
    """Check active web GUI and SSH sessions."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        ssh_stdout, _, _ = ssh_client.execute_command('who 2>/dev/null || echo "No sessions"')

        ssh_sessions = []
        if ssh_stdout and 'No sessions' not in ssh_stdout:
            for line in ssh_stdout.strip().split('\n'):
                if line.strip():
                    parts = line.split()
                    if len(parts) >= 3:
                        user = parts[0]
                        tty = parts[1]
                        login_time = ' '.join(parts[2:4]) if len(parts) >= 4 else parts[2]
                        from_ip = ''
                        if '(' in line and ')' in line:
                            from_ip = line[line.rfind('(')+1:line.rfind(')')]
                        ssh_sessions.append({
                            'user': user,
                            'tty': tty,
                            'login_time': login_time,
                            'from_ip': from_ip
                        })

        web_stdout, _, _ = ssh_client.execute_command(
            'ls -la /tmp/sess_* 2>/dev/null | head -20 || echo "No web sessions"'
        )

        web_conn_stdout, _, _ = ssh_client.execute_command(
            'sockstat -4 | grep -E ":80|:443" | grep -v LISTEN | head -10 2>/dev/null || echo ""'
        )

        web_sessions = []
        if web_conn_stdout and web_conn_stdout.strip():
            for line in web_conn_stdout.strip().split('\n'):
                if line.strip() and ':' in line:
                    parts = line.split()
                    if len(parts) >= 6:
                        foreign = parts[6] if len(parts) > 6 else ''
                        if ':' in foreign:
                            ip = foreign.split(':')[0]
                            web_sessions.append({
                                'user': parts[0],
                                'ip': ip,
                                'last_activity': 'Active connection'
                            })

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'ssh_sessions': ssh_sessions,
            'web_sessions': web_sessions
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-system-users')
def check_system_users():
    """Check /etc/passwd for all users, flagging non-standard ones."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command('cat /etc/passwd')
        ssh_client.disconnect()

        standard_users = {
            'root', 'toor', 'daemon', 'operator', 'bin', 'tty', 'kmem', 'games',
            'news', 'man', 'sshd', 'smmsp', 'mailnull', 'bind', 'unbound', 'proxy',
            '_pflogd', '_dhcp', 'uucp', 'pop', 'auditdistd', 'www', 'ntpd', '_ypldap',
            'hast', 'tests', 'nobody', 'dhcpd', 'cyrus', 'messagebus', 'openvpn',
            'polkitd', 'admin'
        }

        all_users = []
        non_standard = []
        for line in stdout.strip().split('\n'):
            if line.strip() and ':' in line:
                parts = line.split(':')
                username = parts[0]
                uid = parts[2] if len(parts) > 2 else ''
                gecos = parts[4] if len(parts) > 4 else ''
                home = parts[5] if len(parts) > 5 else ''
                shell = parts[6] if len(parts) > 6 else ''

                is_standard = username in standard_users
                suspicious = False
                if not is_standard:
                    suspicious = shell not in ['/usr/sbin/nologin', '/bin/false', '/sbin/nologin', '']
                    if uid.isdigit() and int(uid) >= 1000:
                        suspicious = True

                user_entry = {
                    'username': username,
                    'uid': uid,
                    'gecos': gecos,
                    'home': home,
                    'shell': shell,
                    'standard': is_standard,
                    'suspicious': suspicious
                }
                all_users.append(user_entry)
                if not is_standard:
                    non_standard.append(user_entry)

        return jsonify({
            'success': True,
            'all_users': all_users,
            'non_standard_users': non_standard
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/check-listening-ports')
def check_listening_ports():
    """Check all listening ports on the firewall."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command('sockstat -4 -l')
        stdout6, _, _ = ssh_client.execute_command('sockstat -6 -l')
        ssh_client.disconnect()

        lines = stdout.strip().split('\n')
        lines6 = stdout6.strip().split('\n')

        ports = []
        seen = set()
        for line in (lines + lines6)[1:]:  # skip header
            parts = line.split()
            if len(parts) >= 6:
                user = parts[0]
                command = parts[1]
                pid = parts[2]
                proto = parts[4] if len(parts) > 4 else ''
                local = parts[5] if len(parts) > 5 else ''

                key = f"{proto}:{local}"
                if key in seen:
                    continue
                seen.add(key)

                port = local.rsplit(':', 1)[-1] if ':' in local else ''
                bind_addr = local.rsplit(':', 1)[0] if ':' in local else local

                ports.append({
                    'user': user,
                    'command': command,
                    'pid': pid,
                    'proto': proto,
                    'bind_address': bind_addr,
                    'port': port,
                    'local': local
                })

        return jsonify({
            'success': True,
            'ports': ports,
            'raw_output': stdout + '\n' + stdout6
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Firewall Baseline Endpoints
# ============================================

@hardening_bp.route('/api/hardening/firewall/create-baseline', methods=['POST'])
def create_firewall_baseline():
    """Create firewall rules baseline."""
    try:
        from datetime import datetime
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout_rules, _, _ = ssh_client.execute_command('pfctl -sr')
        stdout_state, _, _ = ssh_client.execute_command('pfctl -sa')

        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        timestamp_file = datetime.now().strftime('%Y%m%d_%H%M%S')
        header = f"# Baseline created: {timestamp}\n"

        ssh_client.execute_command('mkdir -p /root/pf_baselines')
        ssh_client.execute_command(f'echo "{header}{stdout_rules}" > /root/pf_baselines/pf_rules_{timestamp_file}.baseline')
        ssh_client.execute_command(f'echo "{header}{stdout_rules}" > /root/pf_rules.baseline')

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'timestamp': timestamp,
            'output': f"Baseline created: {timestamp}\nSaved to: /root/pf_baselines/pf_rules_{timestamp_file}.baseline\n\nRules captured:\n{stdout_rules[:2000]}"
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/baseline-info')
def get_firewall_baseline_info():
    """Get firewall baseline info including timestamp."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command('head -1 /root/pf_rules.baseline 2>/dev/null || echo "No baseline"')
        ssh_client.disconnect()

        if 'No baseline' in stdout:
            return jsonify({'success': True, 'exists': False})

        timestamp = stdout.replace('# Baseline created:', '').strip() if 'Baseline created' in stdout else 'Unknown'

        return jsonify({
            'success': True,
            'exists': True,
            'timestamp': timestamp
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/baseline-history')
def get_firewall_baseline_history():
    """Get firewall baseline history."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command('ls -1t /root/pf_baselines/pf_rules_*.baseline 2>/dev/null | head -10')

        history = []
        if stdout.strip():
            for filepath in stdout.strip().split('\n'):
                if filepath.strip():
                    ts_stdout, _, _ = ssh_client.execute_command(f'head -1 "{filepath}" 2>/dev/null')
                    timestamp = ts_stdout.replace('# Baseline created:', '').strip() if 'Baseline created' in ts_stdout else 'Unknown'
                    filename = filepath.split('/')[-1]

                    history.append({
                        'timestamp': timestamp,
                        'filename': filename,
                        'filepath': filepath
                    })

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'history': history
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/compare-baseline')
def compare_firewall_baseline():
    """Compare current rules against baseline."""
    import re

    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, exit_code = ssh_client.execute_command('test -f /root/pf_rules.baseline && echo "exists"')
        if 'exists' not in stdout:
            ssh_client.disconnect()
            return jsonify({'success': False, 'error': 'No baseline found. Create one first.'})

        current_stdout, _, _ = ssh_client.execute_command('pfctl -sr 2>/dev/null')
        baseline_stdout, _, _ = ssh_client.execute_command('tail -n +2 /root/pf_rules.baseline 2>/dev/null')

        ssh_client.disconnect()

        def normalize_rule(rule):
            rule = rule.strip()
            if not rule or rule.startswith('#'):
                return None
            rule = rule.replace('"', '')
            rule = ' '.join(rule.split())
            return rule

        def normalize_rules(rules_text):
            normalized = []
            for line in rules_text.strip().split('\n'):
                norm = normalize_rule(line)
                if norm:
                    normalized.append(norm)
            return sorted(normalized)

        current_rules = normalize_rules(current_stdout)
        baseline_rules = normalize_rules(baseline_stdout)

        current_set = set(current_rules)
        baseline_set = set(baseline_rules)

        added = current_set - baseline_set
        removed = baseline_set - current_set

        has_changes = len(added) > 0 or len(removed) > 0

        output_lines = []
        if added:
            output_lines.append(f"=== ADDED RULES ({len(added)}) ===")
            for rule in sorted(added)[:30]:
                output_lines.append(f"+ {rule}")
            if len(added) > 30:
                output_lines.append(f"... and {len(added) - 30} more")
        if removed:
            output_lines.append(f"\n=== REMOVED RULES ({len(removed)}) ===")
            for rule in sorted(removed)[:30]:
                output_lines.append(f"- {rule}")
            if len(removed) > 30:
                output_lines.append(f"... and {len(removed) - 30} more")

        if not has_changes:
            output_lines.append("✓ Rules match baseline - no changes detected")
            output_lines.append(f"\nTotal rules: {len(current_rules)}")

        return jsonify({
            'success': True,
            'has_changes': has_changes,
            'added_count': len(added),
            'removed_count': len(removed),
            'output': '\n'.join(output_lines)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/download-baseline')
def download_firewall_baseline():
    """Download firewall baseline file."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, _, _ = ssh_client.execute_command('cat /root/pf_rules.baseline 2>/dev/null || echo "No baseline found"')
        ssh_client.disconnect()

        return Response(
            stdout,
            mimetype='text/plain',
            headers={'Content-Disposition': 'attachment; filename=pf_rules.baseline'}
        )
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/detect-hidden-anchors')
def detect_hidden_anchors():
    """Detect non-pfSense anchors that could be backdoors."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command("pfctl -a '*' -sr")

        legitimate = ['pfsense', 'miniupnpd', 'openvpn', 'ipsec', 'snort', 'suricata', 'pfb_', 'ntp', 'userrules', 'tftp-proxy']

        lines = stdout.split('\n')
        suspicious = []
        for line in lines:
            if 'anchor' in line.lower():
                is_legit = any(leg in line.lower() for leg in legitimate)
                if not is_legit and line.strip():
                    suspicious.append(line)

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'suspicious_count': len(suspicious),
            'output': '\n'.join(suspicious) if suspicious else stdout[:3000]
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/toggle-monitoring', methods=['POST'])
def toggle_pfctl_monitoring():
    """Enable/disable process accounting for pfctl monitoring."""
    try:
        enabled = request.json.get('enabled', False)
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        if enabled:
            commands = [
                'sysctl kern.acct.enable=1',
                'touch /var/account/acct',
                'accton /var/account/acct'
            ]
            for cmd in commands:
                ssh_client.execute_command(cmd)
            message = 'Process accounting enabled'
        else:
            ssh_client.execute_command('accton')
            message = 'Process accounting disabled'

        ssh_client.disconnect()
        return jsonify({'success': True, 'message': message})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/pfctl-history')
def get_pfctl_history():
    """Get pfctl command history from process accounting."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, stderr, _ = ssh_client.execute_command('lastcomm pfctl 2>/dev/null | head -50 || echo "Process accounting not enabled or no pfctl history"')
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'output': stdout or stderr or 'No pfctl history found'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# PHP Baseline Endpoints
# ============================================

@hardening_bp.route('/api/hardening/php/create-baseline', methods=['POST'])
def create_php_baseline():
    """Create PHP files hash baseline."""
    try:
        from datetime import datetime
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        timestamp_file = datetime.now().strftime('%Y%m%d_%H%M%S')

        ssh_client.execute_command('mkdir -p /root/php_baselines')

        baseline_file = f'/root/php_baselines/www_php_hashes_{timestamp_file}.baseline'
        ssh_client.execute_command(f'echo "# Baseline created: {timestamp}" > {baseline_file}')
        stdout, stderr, exit_code = ssh_client.execute_command(
            f'find /usr/local/www -type f -name "*.php" -exec sha256 {{}} \\; >> {baseline_file} 2>/dev/null; '
            f'wc -l < {baseline_file}'
        )

        ssh_client.execute_command(f'cp {baseline_file} /root/www_php_hashes.baseline')

        file_count = str(int(stdout.strip()) - 1) if stdout and stdout.strip().isdigit() else '0'
        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'file_count': file_count,
            'timestamp': timestamp,
            'message': f'Baseline created with {file_count} PHP files'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/php/lock-baseline', methods=['POST'])
def lock_php_baseline():
    """Lock PHP baseline with chflags."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        ssh_client.execute_command('chflags schg /root/www_php_hashes.baseline')
        ssh_client.disconnect()
        return jsonify({'success': True, 'message': 'Baseline locked'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/php/baseline-info')
def get_php_baseline_info():
    """Get PHP baseline info including timestamp."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command('head -1 /root/www_php_hashes.baseline 2>/dev/null || echo "No baseline"')
        count_stdout, _, _ = ssh_client.execute_command('wc -l < /root/www_php_hashes.baseline 2>/dev/null || echo "0"')
        try:
            file_count = str(int(count_stdout.strip()) - 1) if count_stdout.strip().isdigit() else '0'
        except:
            file_count = '0'

        ssh_client.disconnect()

        if 'No baseline' in stdout:
            return jsonify({'success': True, 'exists': False})

        timestamp = stdout.replace('# Baseline created:', '').strip() if 'Baseline created' in stdout else 'Unknown'

        return jsonify({
            'success': True,
            'exists': True,
            'timestamp': timestamp,
            'file_count': file_count
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/php/baseline-history')
def get_php_baseline_history():
    """Get PHP baseline history."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command('ls -1t /root/php_baselines/www_php_hashes_*.baseline 2>/dev/null | head -10')

        history = []
        if stdout.strip():
            for filepath in stdout.strip().split('\n'):
                if filepath.strip():
                    ts_stdout, _, _ = ssh_client.execute_command(f'head -1 "{filepath}" 2>/dev/null')
                    timestamp = ts_stdout.replace('# Baseline created:', '').strip() if 'Baseline created' in ts_stdout else 'Unknown'
                    count_stdout, _, _ = ssh_client.execute_command(f'wc -l < "{filepath}" 2>/dev/null || echo "0"')
                    try:
                        file_count = str(int(count_stdout.strip()) - 1) if count_stdout.strip().isdigit() else '0'
                    except:
                        file_count = '0'
                    filename = filepath.split('/')[-1]

                    history.append({
                        'timestamp': timestamp,
                        'filename': filename,
                        'filepath': filepath,
                        'file_count': file_count
                    })

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'history': history
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/php/compare-baseline')
def compare_php_baseline():
    """Compare current PHP files against baseline."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command('test -f /root/www_php_hashes.baseline && echo "exists"')
        if 'exists' not in stdout:
            ssh_client.disconnect()
            return jsonify({'success': False, 'error': 'No baseline found. Create one first.'})

        exclude_files = [
            'diag_system_activity.php',
            'csrf-secret.php',
        ]

        current_stdout, _, _ = ssh_client.execute_command(
            'find /usr/local/www -type f -name "*.php" -exec sha256 {} \\; 2>/dev/null | sort'
        )
        baseline_stdout, _, _ = ssh_client.execute_command(
            'tail -n +2 /root/www_php_hashes.baseline 2>/dev/null | sort'
        )

        ssh_client.disconnect()

        def parse_hashes(hash_output, exclude_list):
            result = {}
            for line in hash_output.strip().split('\n'):
                if line.strip() and '=' in line:
                    parts = line.split('=')
                    if len(parts) == 2:
                        file_part = parts[0].strip()
                        hash_val = parts[1].strip()
                        if '(' in file_part and ')' in file_part:
                            filepath = file_part[file_part.find('(')+1:file_part.find(')')]
                            filename = filepath.split('/')[-1]
                            if filename not in exclude_list:
                                result[filepath] = hash_val
            return result

        current_hashes = parse_hashes(current_stdout, exclude_files)
        baseline_hashes = parse_hashes(baseline_stdout, exclude_files)

        modified = []
        added = []
        removed = []

        for filename, hash_val in current_hashes.items():
            if filename not in baseline_hashes:
                added.append(filename)
            elif baseline_hashes[filename] != hash_val:
                modified.append(filename)

        for filename in baseline_hashes:
            if filename not in current_hashes:
                removed.append(filename)

        has_changes = len(modified) > 0 or len(added) > 0 or len(removed) > 0

        output_lines = []
        if modified:
            output_lines.append(f"⚠️ MODIFIED FILES ({len(modified)}):")
            for f in sorted(modified)[:20]:
                output_lines.append(f"  • {f}")
            if len(modified) > 20:
                output_lines.append(f"  ... and {len(modified) - 20} more")

        if added:
            output_lines.append(f"\n🆕 NEW FILES ({len(added)}):")
            for f in sorted(added)[:20]:
                output_lines.append(f"  + {f}")
            if len(added) > 20:
                output_lines.append(f"  ... and {len(added) - 20} more")

        if removed:
            output_lines.append(f"\n🗑️ REMOVED FILES ({len(removed)}):")
            for f in sorted(removed)[:20]:
                output_lines.append(f"  - {f}")
            if len(removed) > 20:
                output_lines.append(f"  ... and {len(removed) - 20} more")

        if not has_changes:
            output_lines.append("✓ All PHP files match baseline - no changes detected")
            output_lines.append(f"\nFiles checked: {len(current_hashes)}")
            output_lines.append(f"Excluded: {', '.join(exclude_files)}")

        return jsonify({
            'success': True,
            'has_changes': has_changes,
            'modified_count': len(modified),
            'added_count': len(added),
            'removed_count': len(removed),
            'output': '\n'.join(output_lines)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/php/download-baseline')
def download_php_baseline():
    """Download PHP baseline file."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        stdout, _, _ = ssh_client.execute_command('cat /root/www_php_hashes.baseline 2>/dev/null || echo "No baseline found"')
        ssh_client.disconnect()

        return Response(
            stdout,
            mimetype='text/plain',
            headers={'Content-Disposition': 'attachment; filename=www_php_hashes.baseline'}
        )
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/php/scan-suspicious')
def scan_suspicious_php():
    """Scan for suspicious PHP patterns."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        exclude_files = ['csrf-secret.php', 'csrf.php']

        patterns = ['eval\\(', 'base64_decode\\(', 'shell_exec\\(', 'system\\(', 'passthru\\(', 'exec\\(']
        results = []

        for pattern in patterns:
            stdout, _, _ = ssh_client.execute_command(
                f'grep -r -l "{pattern}" /usr/local/www/*.php 2>/dev/null | head -20'
            )
            if stdout.strip():
                filtered = [f for f in stdout.strip().split('\n') if not any(ex in f for ex in exclude_files)]
                if filtered:
                    results.append(f"Pattern '{pattern}' found in:\n" + '\n'.join(filtered))

        stdout, _, _ = ssh_client.execute_command(
            'find /usr/local/www -type f -name "*.php" -mtime -7 2>/dev/null | grep -v csrf | head -20'
        )
        if stdout.strip():
            results.append(f"Recently modified PHP files (last 7 days):\n{stdout}")

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'suspicious_count': len(results),
            'output': '\n\n'.join(results) if results else 'No suspicious patterns found'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Hidden Rules Detection (GUI vs Kernel)
# ============================================

@hardening_bp.route('/api/hardening/firewall/detect-hidden-rules')
def detect_hidden_rules():
    """Compare GUI-configured rules against actual pfctl rules."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        pfctl_stdout, _, _ = ssh_client.execute_command('pfctl -sr 2>/dev/null')
        pfctl_rules = [r.strip() for r in pfctl_stdout.strip().split('\n') if r.strip()]

        anchor_stdout, _, _ = ssh_client.execute_command("pfctl -a '*' -sr 2>/dev/null")
        anchor_rules = [r.strip() for r in anchor_stdout.strip().split('\n') if r.strip()]

        ssh_client.disconnect()

        config = deps['parse_pfsense_config']()
        gui_rules = []

        if config:
            filter_section = config.get('filter', {})
            rules = filter_section.get('rule', [])
            if not isinstance(rules, list):
                rules = [rules] if rules else []

            for rule in rules:
                if isinstance(rule, dict):
                    action = rule.get('type', 'pass')
                    interface = rule.get('interface', 'any')
                    protocol = rule.get('protocol', 'any')
                    src = rule.get('source', {})
                    dst = rule.get('destination', {})

                    src_str = 'any' if src.get('any') else src.get('address', src.get('network', 'any'))
                    dst_str = 'any' if dst.get('any') else dst.get('address', dst.get('network', 'any'))
                    dst_port = dst.get('port', '')

                    gui_rules.append({
                        'action': action,
                        'interface': interface,
                        'protocol': protocol,
                        'source': src_str,
                        'destination': dst_str,
                        'port': dst_port,
                        'description': rule.get('descr', '')
                    })

        hidden_rules = []
        suspicious_rules = []

        legitimate_patterns = [
            'anchor', 'scrub', 'nat', 'rdr', 'binat', 'antispoof',
            'block drop', 'block return',
            'dcm_blocklist', 'dcm_whitelist',
            'on lo0', 'pass lo', 'loopback',
            'ipv6-icmp', 'icmp6-type', 'inet6 proto ipv6',
            'neighbrsol', 'neighbradv', 'routersol', 'routeradv',
            'unreach', 'toobig', 'echoreq', 'echorep',
            'fe80::', 'ff02::', '::',
            'bootps', 'bootpc', 'dhcp', 'dhcpv6',
            'allow dhcp', 'DHCP',
            'pfsense', 'miniupnpd', 'openvpn', 'ipsec', 'snort', 'suricata',
            'pfb_', 'ntp', 'userrules', 'tftp-proxy',
            'from firewall host', 'let out anything',
            'pass IPv4 loopback', 'pass IPv6 loopback',
            'ridentifier 100000',
            'label "descr=',
        ]

        backdoor_patterns = [
            ('port 4444', 'Metasploit default reverse shell port'),
            ('port 5555', 'Common backdoor/RAT port'),
            ('port 6666', 'Common backdoor port'),
            ('port 31337', 'Classic hacker port (eleet)'),
            ('port 1337', 'Hacker port'),
            ('port 12345', 'NetBus trojan port'),
            ('port 27374', 'SubSeven trojan port'),
            ('port 1234', 'Common test backdoor port'),
        ]

        for rule in pfctl_rules + anchor_rules:
            rule_lower = rule.lower()

            if not rule or rule.startswith('#'):
                continue

            is_legitimate = any(pat.lower() in rule_lower for pat in legitimate_patterns)

            if is_legitimate:
                continue

            for pattern, reason in backdoor_patterns:
                if pattern in rule_lower and 'pass' in rule_lower:
                    suspicious_rules.append(f"⚠️ {reason}\n   Rule: {rule}")

            if 'pass' in rule_lower and 'block' not in rule_lower:
                hidden_rules.append(rule)

        hidden_rules = list(set(hidden_rules))
        suspicious_rules = list(set(suspicious_rules))

        return jsonify({
            'success': True,
            'hidden_count': len(hidden_rules),
            'suspicious_count': len(suspicious_rules),
            'hidden_rules': hidden_rules[:50],
            'suspicious_rules': suspicious_rules[:20],
            'all_pfctl_rules': pfctl_stdout + '\n\n--- ANCHOR RULES ---\n' + anchor_stdout,
            'gui_rule_count': len(gui_rules),
            'note': 'System rules (IPv6 ICMP, DHCP, loopback) are filtered out as they are legitimate pfSense auto-generated rules.'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/rule-comparison')
def rule_comparison():
    """Get side-by-side comparison of GUI rules vs pfctl rules."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        pfctl_stdout, _, _ = ssh_client.execute_command('pfctl -sr 2>/dev/null')
        ssh_client.disconnect()

        config = deps['parse_pfsense_config']()
        gui_output = []

        if config:
            filter_section = config.get('filter', {})
            rules = filter_section.get('rule', [])
            if not isinstance(rules, list):
                rules = [rules] if rules else []

            for i, rule in enumerate(rules):
                if isinstance(rule, dict):
                    action = rule.get('type', 'pass')
                    interface = rule.get('interface', 'any')
                    protocol = rule.get('protocol', 'any')
                    src = rule.get('source', {})
                    dst = rule.get('destination', {})
                    descr = rule.get('descr', 'No description')

                    src_str = 'any' if src.get('any') else src.get('address', src.get('network', 'any'))
                    dst_str = 'any' if dst.get('any') else dst.get('address', dst.get('network', 'any'))
                    dst_port = dst.get('port', '*')

                    gui_output.append(f"{i+1}. [{action.upper()}] {interface} {protocol} {src_str} -> {dst_str}:{dst_port} ({descr})")

        pfctl_lines = [r for r in pfctl_stdout.strip().split('\n') if r.strip()]

        return jsonify({
            'success': True,
            'gui_rules': '\n'.join(gui_output) if gui_output else 'No GUI rules found',
            'pfctl_rules': pfctl_stdout,
            'gui_count': len(gui_output),
            'pfctl_count': len(pfctl_lines),
            'hidden_count': max(0, len(pfctl_lines) - len(gui_output) - 10)
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/export-analysis')
def export_rule_analysis():
    """Export full rule analysis as text file."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        pfctl_sr, _, _ = ssh_client.execute_command('pfctl -sr 2>/dev/null')
        pfctl_sa, _, _ = ssh_client.execute_command('pfctl -sa 2>/dev/null')
        pfctl_anchors, _, _ = ssh_client.execute_command("pfctl -a '*' -sr 2>/dev/null")

        ssh_client.disconnect()

        from datetime import datetime
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        report = f"""
================================================================================
PFSENSE FIREWALL RULE ANALYSIS REPORT
Generated: {timestamp}
================================================================================

=== PFCTL -SR (Active Rules) ===
{pfctl_sr}

=== PFCTL -SA (Full State) ===
{pfctl_sa}

=== ANCHOR RULES ===
{pfctl_anchors}

================================================================================
END OF REPORT
================================================================================
"""

        return Response(
            report,
            mimetype='text/plain',
            headers={'Content-Disposition': f'attachment; filename=pfsense-rule-analysis-{timestamp[:10]}.txt'}
        )

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Firewall Rules/Aliases/Schedules Display
# ============================================

@hardening_bp.route('/api/hardening/firewall/gui-rules')
def get_gui_rules():
    """Get firewall rules from GUI config."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        filter_section = config.get('filter', {})
        rules = filter_section.get('rule', [])

        if not isinstance(rules, list):
            rules = [rules] if rules else []

        formatted_rules = []
        for i, rule in enumerate(rules):
            if isinstance(rule, dict):
                src = rule.get('source', {})
                dst = rule.get('destination', {})
                formatted_rules.append({
                    'index': i + 1,
                    'action': rule.get('type', 'pass'),
                    'interface': rule.get('interface', 'any'),
                    'protocol': rule.get('protocol', 'any'),
                    'source': 'any' if src.get('any') else src.get('address', src.get('network', 'specific')),
                    'destination': 'any' if dst.get('any') else dst.get('address', dst.get('network', 'specific')),
                    'port': dst.get('port', '*'),
                    'description': rule.get('descr', ''),
                    'disabled': rule.get('disabled') is not None
                })

        return jsonify({
            'success': True,
            'rules': formatted_rules,
            'count': len(formatted_rules)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/firewall/schedules')
def get_schedules():
    """Get firewall schedules."""
    try:
        deps = _get_deps()
        config = deps['parse_pfsense_config']()
        if config is None:
            return jsonify({'success': False, 'error': 'Could not fetch config'})

        schedules_section = config.get('schedules', {})
        schedules = schedules_section.get('schedule', [])

        if not isinstance(schedules, list):
            schedules = [schedules] if schedules else []

        formatted = []
        for sched in schedules:
            if isinstance(sched, dict):
                formatted.append({
                    'name': sched.get('name', 'unknown'),
                    'description': sched.get('descr', ''),
                    'timerange': sched.get('timerange', {})
                })

        return jsonify({
            'success': True,
            'schedules': formatted,
            'count': len(formatted)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ============================================
# Management IP Whitelist (Kernel-Level) - BETA
# ============================================

@hardening_bp.route('/api/hardening/whitelist/list')
def list_whitelist():
    """List all whitelisted IPs."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, _, _ = ssh_client.execute_command(f'cat {WHITELIST_FILE} 2>/dev/null || echo ""')
        ssh_client.disconnect()

        ips = [ip.strip() for ip in stdout.strip().split('\n') if ip.strip() and not ip.startswith('#')]

        return jsonify({
            'success': True,
            'ips': ips
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/status')
def whitelist_status():
    """Check if whitelist is enabled - check for active rules in anchor."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        anchor_stdout, _, _ = ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -sr 2>/dev/null')
        table_stdout, _, _ = ssh_client.execute_command(f'pfctl -t {WHITELIST_TABLE} -T show 2>/dev/null')
        pending_stdout, _, _ = ssh_client.execute_command('test -f /tmp/dcm_whitelist_pending && echo "yes" || echo "no"')

        ssh_client.disconnect()

        has_anchor_rules = bool(anchor_stdout.strip())
        has_table_entries = bool(table_stdout.strip())
        is_pending = pending_stdout.strip() == 'yes'

        enabled = has_anchor_rules

        table_count = len([ip for ip in table_stdout.strip().split('\n') if ip.strip()]) if table_stdout.strip() else 0
        anchor_rules = [r.strip() for r in anchor_stdout.strip().split('\n') if r.strip()] if anchor_stdout.strip() else []

        return jsonify({
            'success': True,
            'enabled': enabled,
            'pending_confirmation': is_pending,
            'details': {
                'table_entries': table_count,
                'anchor_rules_count': len(anchor_rules),
                'anchor_rules': anchor_rules[:5],
                'has_table': has_table_entries
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/add', methods=['POST'])
def add_whitelist_ip():
    """Add an IP to the whitelist."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP address required'})

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        ssh_client.execute_command(f'touch {WHITELIST_FILE}')

        stdout, _, _ = ssh_client.execute_command(f'grep -x "{ip}" {WHITELIST_FILE} 2>/dev/null')
        if stdout.strip():
            ssh_client.disconnect()
            return jsonify({'success': False, 'error': 'IP already in whitelist'})

        ssh_client.execute_command(f'echo "{ip}" >> {WHITELIST_FILE}')
        ssh_client.disconnect()

        return jsonify({'success': True, 'message': f'Added {ip} to whitelist'})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/remove', methods=['POST'])
def remove_whitelist_ip():
    """Remove an IP from the whitelist with instant state kill."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP address required'})

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        escaped_ip = ip.replace('.', '\\.').replace('/', '\\/')
        ssh_client.execute_command(f'sed -i "" "/{escaped_ip}/d" {WHITELIST_FILE}')
        ssh_client.execute_command(f'pfctl -t {WHITELIST_TABLE} -T delete {ip} 2>/dev/null')
        ssh_client.execute_command(f'pfctl -k {ip} 2>/dev/null')

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'message': f'Removed {ip} from whitelist',
            'warning': 'If whitelist is enabled, this IP will be blocked immediately. Existing connections have been terminated.'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/clear', methods=['POST'])
def clear_whitelist():
    """Clear all IPs from whitelist file (does not disable active rules)."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()
        ssh_client.execute_command(f'echo "" > {WHITELIST_FILE}')
        ssh_client.disconnect()

        return jsonify({'success': True, 'message': 'Whitelist file cleared'})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/enable', methods=['POST'])
def enable_whitelist():
    """Enable whitelist protection using pfctl table and rules."""
    try:
        data = request.json or {}
        ssh_port = data.get('ssh_port', 22)
        webgui_port = data.get('webgui_port', 443)
        protect_ssh = data.get('protect_ssh', True)
        protect_webgui = data.get('protect_webgui', True)
        custom_port = data.get('custom_port')

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        output_lines = []
        output_lines.append('=== ENABLING WHITELIST PROTECTION ===\n')

        stdout, _, _ = ssh_client.execute_command(f'cat {WHITELIST_FILE} 2>/dev/null')
        ips = [ip.strip() for ip in stdout.strip().split('\n') if ip.strip() and not ip.startswith('#')]

        if not ips:
            ssh_client.disconnect()
            return jsonify({'success': False, 'error': 'No IPs in whitelist. Add at least one IP first.'})

        output_lines.append(f'Whitelisted IPs: {", ".join(ips)}')

        ports = []
        if protect_ssh:
            ports.append(str(ssh_port))
        if protect_webgui:
            ports.append(str(webgui_port))
            if webgui_port != 80:
                ports.append('80')
        if custom_port:
            ports.append(str(custom_port))

        port_list = ', '.join(ports)
        output_lines.append(f'Protected ports: {port_list}\n')

        output_lines.append('Step 1: Creating whitelist table...')
        ip_list = ' '.join(ips)
        cmd = f'pfctl -t {WHITELIST_TABLE} -T replace {ip_list} 2>&1'
        stdout, stderr, exit_code = ssh_client.execute_command(cmd)
        output_lines.append(f'  Command: pfctl -t {WHITELIST_TABLE} -T replace <IPs>')
        output_lines.append(f'  Result: {stdout or stderr or "OK"}')

        output_lines.append('\nStep 2: Creating whitelist rules...')
        rules = f'''# DCM Management Whitelist Rules
# Generated by DCM Pfsense APT Manager
# Ports: {port_list}

# Allow whitelisted IPs
pass in quick proto tcp from <{WHITELIST_TABLE}> to (self) port {{ {port_list} }}

# Block everyone else from management ports
block in quick log proto tcp from any to (self) port {{ {port_list} }}
'''
        ssh_client.execute_command(f"cat > /tmp/dcm_whitelist_rules.conf << 'RULES_EOF'\n{rules}\nRULES_EOF")
        output_lines.append(f'  Rules written to /tmp/dcm_whitelist_rules.conf')

        output_lines.append('\nStep 3: Loading rules into anchor...')
        cmd = f'pfctl -a {WHITELIST_ANCHOR} -f /tmp/dcm_whitelist_rules.conf 2>&1'
        stdout, stderr, exit_code = ssh_client.execute_command(cmd)
        output_lines.append(f'  Command: pfctl -a {WHITELIST_ANCHOR} -f /tmp/dcm_whitelist_rules.conf')
        if exit_code != 0:
            output_lines.append(f'  ERROR: {stderr}')
            ssh_client.disconnect()
            return jsonify({
                'success': False,
                'error': f'Failed to load rules: {stderr}',
                'output': '\n'.join(output_lines)
            })
        output_lines.append(f'  Result: OK')

        output_lines.append('\nStep 4: Verifying rules...')
        verify_stdout, _, _ = ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -sr 2>/dev/null')
        output_lines.append(f'  Active rules in anchor:')
        for line in verify_stdout.strip().split('\n'):
            if line.strip():
                output_lines.append(f'    {line}')

        output_lines.append('\nStep 5: Setting up 60-second auto-rollback...')
        rollback_script = f'''#!/bin/sh
sleep 60
if [ -f /tmp/dcm_whitelist_pending ]; then
    echo "Auto-rollback triggered" >> /tmp/dcm_whitelist.log
    pfctl -a {WHITELIST_ANCHOR} -F all 2>/dev/null
    pfctl -t {WHITELIST_TABLE} -T flush 2>/dev/null
    rm -f /tmp/dcm_whitelist_pending
fi
'''
        ssh_client.execute_command(f"cat > /tmp/dcm_whitelist_rollback.sh << 'SCRIPT'\n{rollback_script}\nSCRIPT")
        ssh_client.execute_command('chmod +x /tmp/dcm_whitelist_rollback.sh')
        ssh_client.execute_command('touch /tmp/dcm_whitelist_pending')
        ssh_client.execute_command('nohup /tmp/dcm_whitelist_rollback.sh >/dev/null 2>&1 &')
        output_lines.append('  Auto-rollback armed - will trigger in 60 seconds if not confirmed')

        ssh_client.disconnect()

        output_lines.append('\n=== WHITELIST ENABLED ===')
        output_lines.append('⚠️ CONFIRM WITHIN 60 SECONDS OR RULES WILL AUTO-REVERT')

        return jsonify({
            'success': True,
            'message': 'Whitelist enabled - CONFIRM WITHIN 60 SECONDS!',
            'output': '\n'.join(output_lines),
            'needs_confirmation': True
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/confirm', methods=['POST'])
def confirm_whitelist():
    """Confirm whitelist changes - cancels the auto-rollback."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        output_lines = []
        output_lines.append('=== CONFIRMING WHITELIST ===\n')

        ssh_client.execute_command('rm -f /tmp/dcm_whitelist_pending')
        output_lines.append('✓ Removed pending flag')

        ssh_client.execute_command('pkill -f dcm_whitelist_rollback.sh 2>/dev/null || true')
        output_lines.append('✓ Killed rollback timer')

        verify_stdout, _, _ = ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -sr 2>/dev/null')
        if verify_stdout.strip():
            output_lines.append('✓ Whitelist rules are active')
        else:
            output_lines.append('⚠ Warning: No rules found in anchor')

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'message': 'Whitelist confirmed! Rules are now permanent.',
            'output': '\n'.join(output_lines)
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/disable', methods=['POST'])
def disable_whitelist():
    """Disable whitelist protection - remove all rules and table."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        output_lines = []
        output_lines.append('=== DISABLING WHITELIST PROTECTION ===\n')

        output_lines.append('Step 1: Cancelling pending operations...')
        ssh_client.execute_command('rm -f /tmp/dcm_whitelist_pending')
        ssh_client.execute_command('pkill -f dcm_whitelist_rollback.sh 2>/dev/null || true')
        output_lines.append('  ✓ Cancelled pending rollback')

        output_lines.append('\nStep 2: Current rules in anchor:')
        current_rules, _, _ = ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -sr 2>/dev/null')
        if current_rules.strip():
            for line in current_rules.strip().split('\n'):
                output_lines.append(f'  {line}')
        else:
            output_lines.append('  (no rules found)')

        output_lines.append('\nStep 3: Flushing anchor rules...')
        cmd = f'pfctl -a {WHITELIST_ANCHOR} -F all 2>&1'
        stdout, stderr, exit_code = ssh_client.execute_command(cmd)
        output_lines.append(f'  Command: {cmd}')
        output_lines.append(f'  Result: {stdout or stderr or "OK"}')

        output_lines.append('\nStep 4: Flushing whitelist table...')
        cmd = f'pfctl -t {WHITELIST_TABLE} -T flush 2>&1'
        stdout, stderr, exit_code = ssh_client.execute_command(cmd)
        output_lines.append(f'  Command: {cmd}')
        output_lines.append(f'  Result: {stdout or stderr or "OK"}')

        output_lines.append('\nStep 5: Killing whitelist table...')
        cmd = f'pfctl -t {WHITELIST_TABLE} -T kill 2>&1'
        stdout, stderr, exit_code = ssh_client.execute_command(cmd)
        output_lines.append(f'  Command: {cmd}')
        output_lines.append(f'  Result: {stdout or stderr or "OK"}')

        output_lines.append('\nStep 6: Verifying cleanup...')
        verify_anchor, _, _ = ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -sr 2>/dev/null')
        verify_table, _, _ = ssh_client.execute_command(f'pfctl -t {WHITELIST_TABLE} -T show 2>/dev/null')

        if verify_anchor.strip():
            output_lines.append(f'  ⚠ Anchor still has rules - trying force flush')
            ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -F rules 2>/dev/null')
            ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -F Tables 2>/dev/null')
        else:
            output_lines.append('  ✓ Anchor is empty')

        if verify_table.strip():
            output_lines.append(f'  ⚠ Table still has entries')
        else:
            output_lines.append('  ✓ Table is empty/removed')

        output_lines.append('\nStep 7: Cleaning up...')
        ssh_client.execute_command('rm -f /tmp/dcm_whitelist_rules.conf /tmp/dcm_whitelist_rollback.sh')
        output_lines.append('  ✓ Removed temporary files')

        ssh_client.disconnect()

        output_lines.append('\n=== WHITELIST DISABLED ===')
        output_lines.append('All management ports are now accessible from any IP.')

        return jsonify({
            'success': True,
            'message': 'Whitelist disabled',
            'output': '\n'.join(output_lines)
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@hardening_bp.route('/api/hardening/whitelist/rollback', methods=['POST'])
def rollback_whitelist():
    """Emergency rollback - aggressively remove all whitelist rules."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        output_lines = []
        output_lines.append('=== EMERGENCY ROLLBACK ===\n')

        commands = [
            ('Cancelling pending flag', 'rm -f /tmp/dcm_whitelist_pending'),
            ('Killing rollback script', 'pkill -f dcm_whitelist_rollback.sh 2>/dev/null || true'),
            ('Flushing anchor (all)', f'pfctl -a {WHITELIST_ANCHOR} -F all 2>/dev/null'),
            ('Flushing anchor (rules)', f'pfctl -a {WHITELIST_ANCHOR} -F rules 2>/dev/null'),
            ('Flushing anchor (Tables)', f'pfctl -a {WHITELIST_ANCHOR} -F Tables 2>/dev/null'),
            ('Flushing table', f'pfctl -t {WHITELIST_TABLE} -T flush 2>/dev/null'),
            ('Killing table', f'pfctl -t {WHITELIST_TABLE} -T kill 2>/dev/null'),
            ('Removing temp files', 'rm -f /tmp/dcm_whitelist_*.conf /tmp/dcm_whitelist_*.sh'),
        ]

        for desc, cmd in commands:
            output_lines.append(f'{desc}...')
            stdout, stderr, _ = ssh_client.execute_command(cmd)
            result = stdout or stderr or 'done'
            output_lines.append(f'  $ {cmd}')
            output_lines.append(f'  → {result}')

        output_lines.append('\nVerification:')
        verify_anchor, _, _ = ssh_client.execute_command(f'pfctl -a {WHITELIST_ANCHOR} -sr 2>/dev/null')
        verify_table, _, _ = ssh_client.execute_command(f'pfctl -t {WHITELIST_TABLE} -T show 2>/dev/null')

        output_lines.append(f'  Anchor rules: {"STILL HAS RULES!" if verify_anchor.strip() else "empty ✓"}')
        output_lines.append(f'  Table entries: {"STILL HAS ENTRIES!" if verify_table.strip() else "empty ✓"}')

        ssh_client.disconnect()

        output_lines.append('\n=== ROLLBACK COMPLETE ===')

        return jsonify({
            'success': True,
            'message': 'Emergency rollback completed',
            'output': '\n'.join(output_lines)
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})
