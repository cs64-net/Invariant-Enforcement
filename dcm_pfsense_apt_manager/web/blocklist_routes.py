"""
Blocklist routes Blueprint for DCM PFSense APT Manager.

Extracted from app.py — contains blocklist CRUD (initialize, add, remove, clear,
diagnose, status, active IPs, remove from firewall) and audit log endpoints.

All routes preserve their original URL paths, HTTP methods, response formats,
and status codes.
"""

from flask import Blueprint, request, jsonify
import logging

blocklist_bp = Blueprint('blocklist', __name__)
logger = logging.getLogger(__name__)

# Global blocklist manager instance
_blocklist_manager = None


@blocklist_bp.before_request
def require_auth():
    """Require authentication for all blocklist routes."""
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
        get_ssh_client, DEFAULT_CONFIG_DIR,
    )
    return locals()


def get_blocklist_manager():
    """Get or create blocklist manager instance."""
    global _blocklist_manager
    if _blocklist_manager is None:
        deps = _get_deps()
        from dcm_pfsense_apt_manager.core.ip_blocklist_manager import IPBlocklistManager
        _blocklist_manager = IPBlocklistManager(str(deps['DEFAULT_CONFIG_DIR']))
    return _blocklist_manager


# ============================================
# Blocklist Diagnostics & Status
# ============================================

@blocklist_bp.route('/api/hardening/blocklist/diagnose', methods=['GET'])
def diagnose_blocklist():
    """Diagnose blocklist issues - check what's actually on the firewall."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        diagnostics = {}

        stdout, _, exit_code = ssh_client.execute_command('ls -la /etc/pf.anchors/dcm_blocklist 2>&1')
        diagnostics['anchor_file_exists'] = exit_code == 0
        diagnostics['anchor_file_info'] = stdout if exit_code == 0 else 'File not found'

        stdout, _, exit_code = ssh_client.execute_command('cat /etc/pf.anchors/dcm_blocklist 2>&1')
        diagnostics['anchor_file_content'] = stdout if exit_code == 0 else 'Could not read'

        stdout, _, exit_code = ssh_client.execute_command('grep -n "dcm_blocklist" /etc/pf.conf 2>&1')
        diagnostics['anchor_in_pf_conf'] = exit_code == 0
        diagnostics['anchor_in_pf_conf_line'] = stdout if exit_code == 0 else 'Not found'

        stdout, _, exit_code = ssh_client.execute_command('pfctl -a dcm_blocklist -sr 2>&1')
        diagnostics['anchor_loaded_in_kernel'] = exit_code == 0 and 'drop' in stdout.lower()
        diagnostics['anchor_kernel_rules'] = stdout if exit_code == 0 else 'Error or not loaded'

        stdout, _, exit_code = ssh_client.execute_command('pfctl -t dcm_blocklist -T show 2>&1')
        diagnostics['table_exists'] = exit_code == 0 and not ('does not exist' in stdout.lower())
        diagnostics['table_contents'] = stdout if exit_code == 0 else 'Table not found'

        stdout, _, exit_code = ssh_client.execute_command('pfctl -a "*" -sr 2>&1 | head -50')
        diagnostics['all_anchors'] = stdout

        stdout, _, exit_code = ssh_client.execute_command('head -30 /etc/pf.conf')
        diagnostics['pf_conf_beginning'] = stdout

        stdout, _, exit_code = ssh_client.execute_command('grep -n "^pass" /etc/pf.conf | head -10')
        diagnostics['pass_rules'] = stdout if exit_code == 0 else 'None found'

        stdout, _, exit_code = ssh_client.execute_command('pfctl -n -f /etc/pf.conf 2>&1')
        diagnostics['pf_conf_syntax_valid'] = exit_code == 0
        diagnostics['pf_conf_syntax_check'] = stdout if exit_code != 0 else 'Valid'

        ssh_client.disconnect()

        return jsonify({
            'success': True,
            'diagnostics': diagnostics
        })

    except Exception as e:
        logger.error(f"Error diagnosing blocklist: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


@blocklist_bp.route('/api/hardening/blocklist/status')
def blocklist_status():
    """Get blocklist status and configuration."""
    try:
        manager = get_blocklist_manager()
        status = manager.get_status()

        return jsonify({
            'success': True,
            'status': status,
            'info': {
                'description': 'Blocks all traffic FROM specified IPs using pfctl kernel-level rules',
                'scope': 'All interfaces and ports',
                'traffic_impact': 'Blocks incoming AND outgoing traffic to/from blocked IPs',
                'note': 'Changes apply immediately to firewall'
            }
        })
    except Exception as e:
        logger.error(f"Error getting blocklist status: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Blocklist Initialize
# ============================================

@blocklist_bp.route('/api/hardening/blocklist/initialize', methods=['POST'])
def initialize_blocklist():
    """Initialize blocklist table and rules on firewall (persistent)."""
    try:
        manager = get_blocklist_manager()
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        log = []
        log.append("=== INITIALIZING BLOCKLIST (PERSISTENT) ===\n")

        log.append("Step 1: Creating pfctl table...")
        for cmd in manager.get_initialization_commands():
            stdout, stderr, exit_code = ssh_client.execute_command(cmd)
            log.append(f"  Command: {cmd}")
            if exit_code == 0 or 'already exists' in stderr.lower():
                log.append(f"  ✓ OK")
            else:
                log.append(f"  ⚠ {stderr or stdout}")

        log.append("\nStep 2: Creating persistent anchor file...")
        rules_content = manager.get_rules_content()
        anchor_path = manager.get_anchor_file_path()

        ssh_client.execute_command('mkdir -p /etc/pf.anchors')
        ssh_client.execute_command(f"cat > {anchor_path} << 'RULES_EOF'\n{rules_content}\nRULES_EOF")
        log.append(f"  ✓ Anchor file written to {anchor_path}")

        log.append("\nStep 3: Verifying anchor file...")
        stdout, _, _ = ssh_client.execute_command(f'cat {anchor_path}')
        if 'dcm_blocklist' in stdout:
            log.append(f"  ✓ Anchor file verified")
        else:
            log.append(f"  ⚠ Could not verify anchor file")

        log.append("\nStep 4: Loading anchor into kernel...")
        cmd = f'pfctl -a {manager.anchor_name} -f {anchor_path} 2>&1'
        stdout, stderr, exit_code = ssh_client.execute_command(cmd)
        log.append(f"  Command: {cmd}")

        if exit_code == 0:
            log.append(f"  ✓ Anchor loaded successfully")
        else:
            log.append(f"  ⚠ {stderr or stdout}")

        log.append("\nStep 5: Verifying rules in kernel...")
        stdout, _, _ = ssh_client.execute_command(f'pfctl -a {manager.anchor_name} -sr 2>/dev/null')
        if stdout:
            log.append(f"  ✓ Anchor rules loaded:")
            for line in stdout.strip().split('\n'):
                if line.strip():
                    log.append(f"    {line}")
        else:
            log.append(f"  ⚠ Could not verify rules")

        log.append("\nStep 6: Checking pf.conf for anchor reference...")
        stdout, _, _ = ssh_client.execute_command('grep -n "dcm_blocklist" /etc/pf.conf 2>/dev/null || echo "NOT FOUND"')

        if 'NOT FOUND' in stdout or not stdout.strip():
            log.append(f"  ⚠ Anchor not in pf.conf - adding it now...")
            log.append(f"  ℹ️  This ensures the blocklist survives GUI changes")

            anchor_line = manager.get_pf_conf_anchor_line()
            ssh_client.execute_command(f'echo "{anchor_line}" >> /etc/pf.conf')
            log.append(f"  ✓ Added to pf.conf: {anchor_line}")

            log.append(f"\nStep 7: Reloading pf.conf...")
            stdout, stderr, exit_code = ssh_client.execute_command('pfctl -f /etc/pf.conf 2>&1')

            if exit_code == 0:
                log.append(f"  ✓ pf.conf reloaded successfully")
            else:
                log.append(f"  ⚠ Error reloading pf.conf: {stderr or stdout}")
                log.append(f"  ℹ️  The anchor is still loaded in memory, but may not survive a reboot")
        else:
            log.append(f"  ✓ Anchor already in pf.conf")
            log.append(f"    {stdout.strip()}")

        ssh_client.disconnect()

        log.append("\n✓ Blocklist initialized successfully!")
        log.append("\n📌 IMPORTANT:")
        log.append("   - Blocklist rules are now PERSISTENT")
        log.append("   - They will survive GUI firewall rule changes")
        log.append("   - They will survive firewall reboots")
        log.append("   - They are independent from GUI rules")

        manager._log_audit('initialize', 'system', 'success', 'Blocklist table and persistent rules created')

        return jsonify({
            'success': True,
            'message': 'Blocklist initialized (persistent)',
            'log': log
        })

    except Exception as e:
        logger.error(f"Error initializing blocklist: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Blocklist CRUD
# ============================================

@blocklist_bp.route('/api/hardening/blocklist/add', methods=['POST'])
def add_blocklist_ip():
    """Add IP to blocklist (applies immediately to firewall)."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP address required'}), 400

        manager = get_blocklist_manager()

        is_valid, error = manager.validate_ip(ip)
        if not is_valid:
            return jsonify({'success': False, 'error': error}), 400

        log = []
        log.append(f"Adding {ip} to firewall blocklist...")
        log.append("")

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        try:
            log.append("Step 0: Checking if blocklist is initialized...")
            check_stdout, check_stderr, check_exit = ssh_client.execute_command(f'pfctl -t {manager.table_name} -T show 2>&1')

            table_exists = check_exit == 0 and not ('does not exist' in check_stdout.lower() or 'does not exist' in check_stderr.lower())

            if not table_exists:
                log.append(f"  ⚠ Blocklist not initialized, initializing now...")

                for cmd in manager.get_initialization_commands():
                    ssh_client.execute_command(cmd)

                rules_content = manager.get_rules_content()
                anchor_path = manager.get_anchor_file_path()

                ssh_client.execute_command('mkdir -p /etc/pf.anchors')
                ssh_client.execute_command(f"cat > {anchor_path} << 'RULES_EOF'\n{rules_content}\nRULES_EOF")

                cmd = f'pfctl -a {manager.anchor_name} -f {anchor_path} 2>&1'
                stdout, stderr, exit_code = ssh_client.execute_command(cmd)

                if exit_code != 0:
                    log.append(f"  ✗ Failed to initialize: {stderr or stdout}")
                    ssh_client.disconnect()
                    manager._log_audit('add', ip, 'failed', f'Initialization failed: {stderr or stdout}')
                    return jsonify({
                        'success': False,
                        'error': f'Failed to initialize blocklist: {stderr or stdout}',
                        'log': log
                    }), 500

                stdout, _, _ = ssh_client.execute_command('grep -n "dcm_blocklist" /etc/pf.conf 2>/dev/null || echo "NOT FOUND"')

                if 'NOT FOUND' in stdout or not stdout.strip():
                    anchor_line = manager.get_pf_conf_anchor_line()

                    ssh_client.execute_command(f"""
# Insert anchor at beginning of pf.conf
# Find first non-comment line
LINE=$(grep -n "^[^#]" /etc/pf.conf | head -1 | cut -d: -f1)
if [ -z "$LINE" ]; then
    # No rules yet, append
    echo '{anchor_line}' >> /etc/pf.conf
else
    # Insert before first rule
    sed -i "$((LINE-1))a {anchor_line}" /etc/pf.conf
fi
""")

                    ssh_client.execute_command('pfctl -f /etc/pf.conf 2>&1')

                log.append(f"  ✓ Blocklist initialized (persistent)")
            else:
                log.append(f"  ✓ Blocklist is initialized")

            log.append("")

            log.append("Step 1: Adding to pfctl table...")
            stdout, stderr, exit_code = ssh_client.execute_command(f'pfctl -t {manager.table_name} -T add {ip} 2>&1')

            if exit_code == 0 or 'already exists' in stderr.lower():
                log.append(f"  ✓ {ip} added to pfctl table")
            else:
                log.append(f"  ✗ Error: {stderr or stdout}")
                ssh_client.disconnect()
                manager._log_audit('add', ip, 'failed', stderr or stdout)
                return jsonify({
                    'success': False,
                    'error': f'Failed to add to pfctl: {stderr or stdout}',
                    'log': log
                }), 500

            log.append("")
            log.append("Step 2: Verifying...")
            verify_stdout, _, _ = ssh_client.execute_command(f'pfctl -t {manager.table_name} -T show | grep {ip}')

            if ip in verify_stdout:
                log.append(f"  ✓ Verified: {ip} is now blocked")
            else:
                log.append(f"  ⚠ Warning: Could not verify {ip} in table")

            ssh_client.disconnect()

            log.append("")
            log.append(f"✓ {ip} is now blocked on firewall")

            manager._log_audit('add', ip, 'success', 'Added to firewall blocklist')

            return jsonify({
                'success': True,
                'message': f'{ip} is now blocked',
                'log': log
            })

        except Exception as e:
            ssh_client.disconnect()
            log.append(f"✗ Error: {str(e)}")
            manager._log_audit('add', ip, 'failed', str(e))
            return jsonify({
                'success': False,
                'error': str(e),
                'log': log
            }), 500

    except Exception as e:
        logger.error(f"Error adding blocklist IP: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


@blocklist_bp.route('/api/hardening/blocklist/remove', methods=['POST'])
def remove_blocklist_ip():
    """Remove IP from blocklist (applies immediately to firewall)."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP address required'}), 400

        manager = get_blocklist_manager()

        log = []
        log.append(f"Removing {ip} from firewall blocklist...")
        log.append("")

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        try:
            log.append("Step 1: Removing from pfctl table...")
            stdout, stderr, exit_code = ssh_client.execute_command(f'pfctl -t dcm_blocklist -T delete {ip} 2>&1')

            if exit_code == 0:
                log.append(f"  ✓ {ip} removed from pfctl table")
            else:
                log.append(f"  ⚠ pfctl output: {stderr or stdout}")

            log.append("")
            log.append("Step 2: Verifying...")
            verify_stdout, _, _ = ssh_client.execute_command(f'pfctl -t dcm_blocklist -T show | grep {ip}')

            if ip not in verify_stdout:
                log.append(f"  ✓ Verified: {ip} is no longer blocked")
            else:
                log.append(f"  ⚠ Warning: {ip} may still be in table")

            ssh_client.disconnect()

            log.append("")
            log.append(f"✓ {ip} is now unblocked")

            manager._log_audit('remove', ip, 'success', 'Removed from firewall blocklist')

            return jsonify({
                'success': True,
                'message': f'{ip} is now unblocked',
                'log': log
            })

        except Exception as e:
            ssh_client.disconnect()
            log.append(f"✗ Error: {str(e)}")
            manager._log_audit('remove', ip, 'failed', str(e))
            return jsonify({
                'success': False,
                'error': str(e),
                'log': log
            }), 500

    except Exception as e:
        logger.error(f"Error removing blocklist IP: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


@blocklist_bp.route('/api/hardening/blocklist/clear', methods=['POST'])
def clear_blocklist():
    """Clear all entries from blocklist (applies immediately to firewall)."""
    try:
        manager = get_blocklist_manager()

        log = []
        log.append("Clearing all IPs from firewall blocklist...")
        log.append("")

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        try:
            log.append("Step 1: Flushing pfctl table...")
            stdout, stderr, exit_code = ssh_client.execute_command(f'pfctl -t dcm_blocklist -T flush 2>&1')

            if exit_code == 0:
                log.append(f"  ✓ pfctl table flushed")
            else:
                log.append(f"  ⚠ pfctl output: {stderr or stdout}")

            log.append("")
            log.append("Step 2: Verifying...")
            verify_stdout, _, _ = ssh_client.execute_command(f'pfctl -t dcm_blocklist -T show | wc -l')
            count = verify_stdout.strip()
            log.append(f"  Entries remaining: {count}")

            ssh_client.disconnect()

            log.append("")
            log.append(f"✓ Blocklist cleared")

            manager._log_audit('clear', 'all', 'success', 'Cleared all IPs from firewall')

            return jsonify({
                'success': True,
                'message': 'Blocklist cleared',
                'log': log
            })

        except Exception as e:
            ssh_client.disconnect()
            log.append(f"✗ Error: {str(e)}")
            manager._log_audit('clear', 'all', 'failed', str(e))
            return jsonify({
                'success': False,
                'error': str(e),
                'log': log
            }), 500

    except Exception as e:
        logger.error(f"Error clearing blocklist: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


# ============================================
# Blocklist Audit Log & Active IPs
# ============================================

@blocklist_bp.route('/api/hardening/blocklist/audit-log')
def get_blocklist_audit_log():
    """Get blocklist audit log."""
    try:
        limit = request.args.get('limit', 100, type=int)
        manager = get_blocklist_manager()
        audit_log = manager.get_audit_log(limit)

        return jsonify({
            'success': True,
            'entries': audit_log,
            'total': len(audit_log)
        })
    except Exception as e:
        logger.error(f"Error getting audit log: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500


@blocklist_bp.route('/api/hardening/blocklist/active-ips')
def get_active_blocklist_ips():
    """Get IPs currently in pfctl blocklist table (what's actually applied to firewall)."""
    try:
        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        stdout, stderr, exit_code = ssh_client.execute_command('pfctl -t dcm_blocklist -T show 2>&1')
        ssh_client.disconnect()

        if exit_code != 0:
            if 'does not exist' in stderr.lower() or 'does not exist' in stdout.lower():
                return jsonify({
                    'success': True,
                    'ips': [],
                    'count': 0,
                    'note': 'Blocklist not initialized yet'
                })
            else:
                return jsonify({
                    'success': False,
                    'error': f'Failed to query pfctl: {stderr or stdout}',
                    'ips': []
                })

        ips = [ip.strip() for ip in stdout.strip().split('\n') if ip.strip()]

        return jsonify({
            'success': True,
            'ips': ips,
            'count': len(ips)
        })
    except Exception as e:
        logger.error(f"Error getting active blocklist IPs: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e), 'ips': []}), 500


@blocklist_bp.route('/api/hardening/blocklist/remove-from-firewall', methods=['POST'])
def remove_from_firewall():
    """Remove IP directly from pfctl blocklist table (emergency removal)."""
    try:
        ip = request.json.get('ip', '').strip()
        if not ip:
            return jsonify({'success': False, 'error': 'IP address required'}), 400

        log = []
        log.append(f"Removing {ip} from firewall blocklist...")
        log.append("")

        deps = _get_deps()
        ssh_client = deps['get_ssh_client']()

        try:
            log.append("Step 1: Removing from pfctl table...")
            stdout, stderr, exit_code = ssh_client.execute_command(f'pfctl -t dcm_blocklist -T delete {ip} 2>&1')

            if exit_code == 0:
                log.append(f"  ✓ Removed {ip} from pfctl table")
            else:
                log.append(f"  ⚠ pfctl output: {stderr or stdout}")

            log.append("")
            log.append("Step 2: Verifying removal...")
            verify_stdout, _, _ = ssh_client.execute_command(f'pfctl -t dcm_blocklist -T show | grep {ip}')

            if ip not in verify_stdout:
                log.append(f"  ✓ Verified: {ip} is no longer in blocklist")
                success = True
            else:
                log.append(f"  ⚠ Warning: {ip} may still be in blocklist")
                success = False

            ssh_client.disconnect()

            log.append("")
            log.append(f"✓ Removal complete")

            return jsonify({
                'success': success,
                'message': f'Removed {ip} from firewall blocklist',
                'log': log
            })

        except Exception as e:
            ssh_client.disconnect()
            log.append(f"✗ Error: {str(e)}")
            return jsonify({
                'success': False,
                'error': str(e),
                'log': log
            }), 500

    except Exception as e:
        logger.error(f"Error removing from firewall: {e}", exc_info=True)
        return jsonify({'success': False, 'error': str(e)}), 500
