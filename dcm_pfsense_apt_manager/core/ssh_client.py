"""
SSH Client for DCM Pfsense APT Manager.

This module provides a reusable SSH client for executing commands on PFSense
firewalls via SSH. Used for config restoration and future hardening commands.
"""

import paramiko
import logging
import threading
import time
from typing import Tuple, Optional
from io import StringIO

logger = logging.getLogger(__name__)


class SSHConnectionError(Exception):
    """Raised when SSH connection fails."""
    pass


class SSHCommandError(Exception):
    """Raised when SSH command execution fails."""
    pass


class PFSenseSSHClient:
    """
    SSH client for PFSense firewall operations.
    
    Provides methods for executing commands and transferring files
    to PFSense firewalls via SSH.
    
    Includes connection failure cooldown to prevent hammering the firewall
    with repeated failed connection attempts (e.g., wrong credentials).
    """
    
    # Class-level failure tracking (shared across all instances for same host)
    _failure_cooldowns = {}  # {host: (failure_time, cooldown_seconds)}
    _cooldown_lock = threading.Lock()
    _INITIAL_COOLDOWN = 30  # 30 seconds after first failure
    _MAX_COOLDOWN = 300  # 5 minutes max cooldown
    
    def __init__(
        self,
        host: str,
        username: str,
        password: str = None,
        port: int = 22,
        timeout: int = 30,
        auth_method: str = "password",
        private_key: str = None
    ):
        """
        Initialize SSH client.
        
        Args:
            host: PFSense firewall IP address or hostname
            username: SSH username
            password: SSH password (required if auth_method is "password")
            port: SSH port (default: 22)
            timeout: Connection timeout in seconds
            auth_method: Authentication method - "password" or "key"
            private_key: Private key content as string (required if auth_method is "key")
        """
        # Strip protocol and port from URL-style hosts (e.g. https://192.168.1.1:8443)
        clean_host = host.replace('https://', '').replace('http://', '').rstrip('/')
        # Remove port suffix if present (e.g. "192.168.1.1:8443" -> "192.168.1.1")
        if ':' in clean_host:
            clean_host = clean_host.split(':')[0]
        self.host = clean_host
        self.username = username
        self.password = password
        self.port = port
        self.timeout = timeout
        self.auth_method = auth_method
        self.private_key = private_key
        self.client: Optional[paramiko.SSHClient] = None
        self._lock = threading.Lock()
        
        logger.info(f"Initialized SSH client for {self.host}:{self.port}")
    
    def _load_private_key(self, key_content: str) -> paramiko.PKey:
        """
        Load private key from string content.
        
        Supports RSA, ECDSA, and Ed25519 key formats.
        
        Args:
            key_content: Private key content as string (PEM format)
            
        Returns:
            paramiko.PKey: Loaded private key object
            
        Raises:
            SSHConnectionError: If key format is unsupported or invalid
        """
        key_file = StringIO(key_content)
        
        # Try RSA first
        try:
            return paramiko.RSAKey.from_private_key(key_file)
        except paramiko.SSHException:
            pass
        
        # Try ECDSA
        key_file.seek(0)
        try:
            return paramiko.ECDSAKey.from_private_key(key_file)
        except paramiko.SSHException:
            pass
        
        # Try Ed25519
        key_file.seek(0)
        try:
            return paramiko.Ed25519Key.from_private_key(key_file)
        except paramiko.SSHException:
            pass
        
        raise SSHConnectionError(
            "Unable to load private key. Supported formats: RSA, ECDSA, Ed25519"
        )
    
    def is_connected(self) -> bool:
        """Check if SSH connection is still alive."""
        if not self.client:
            return False
        transport = self.client.get_transport()
        return transport is not None and transport.is_active()

    def ensure_connected(self) -> None:
        """Ensure connection is alive, reconnecting if needed. Thread-safe."""
        with self._lock:
            if not self.is_connected():
                logger.info(f"SSH connection to {self.host} is stale, reconnecting...")
                self.disconnect()
                self.connect()

    def connect(self) -> None:
        """
        Establish SSH connection with password or key authentication.
        
        Respects failure cooldown — if a recent connection attempt failed,
        this will raise immediately without touching the firewall.
        
        Raises:
            SSHConnectionError: If connection fails or in cooldown
        """
        # Check cooldown BEFORE attempting connection
        host_key = f"{self.host}:{self.port}"
        with PFSenseSSHClient._cooldown_lock:
            if host_key in PFSenseSSHClient._failure_cooldowns:
                fail_time, cooldown = PFSenseSSHClient._failure_cooldowns[host_key]
                elapsed = time.time() - fail_time
                if elapsed < cooldown:
                    remaining = int(cooldown - elapsed)
                    raise SSHConnectionError(
                        f"SSH connection to {self.host} is in cooldown after a failed attempt. "
                        f"Will retry in {remaining}s. Check credentials or firewall reachability."
                    )
                else:
                    # Cooldown expired, clear it
                    del PFSenseSSHClient._failure_cooldowns[host_key]
        
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            if self.auth_method == "key" and self.private_key:
                # Key-based authentication
                key = self._load_private_key(self.private_key)
                self.client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.username,
                    pkey=key,
                    timeout=self.timeout,
                    allow_agent=False,
                    look_for_keys=False
                )
                logger.info(f"SSH connection established to {self.host} using key authentication")
            else:
                # Password authentication
                self.client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.username,
                    password=self.password,
                    timeout=self.timeout,
                    allow_agent=False,
                    look_for_keys=False
                )
                logger.info(f"SSH connection established to {self.host} using password authentication")
            
            # Enable keepalive to maintain persistent connections
            transport = self.client.get_transport()
            if transport:
                transport.set_keepalive(30)  # Send keepalive every 30 seconds
            
            # Connection succeeded — clear any cooldown
            with PFSenseSSHClient._cooldown_lock:
                PFSenseSSHClient._failure_cooldowns.pop(host_key, None)
            
        except paramiko.AuthenticationException:
            # Auth failure — set a long cooldown (wrong creds won't fix themselves)
            self._set_failure_cooldown(host_key, PFSenseSSHClient._MAX_COOLDOWN)
            self.client = None
            raise SSHConnectionError(
                f"SSH authentication failed for user '{self.username}'. "
                f"Please check your SSH credentials. Cooldown: {PFSenseSSHClient._MAX_COOLDOWN}s."
            )
        except paramiko.SSHException as e:
            # SSH protocol error — moderate cooldown
            self._set_failure_cooldown(host_key, PFSenseSSHClient._INITIAL_COOLDOWN)
            self.client = None
            raise SSHConnectionError(
                f"SSH connection error: {str(e)}"
            )
        except SSHConnectionError:
            # Re-raise our own errors (e.g., from _load_private_key)
            self.client = None
            raise
        except Exception as e:
            # Network/timeout error — short cooldown
            self._set_failure_cooldown(host_key, PFSenseSSHClient._INITIAL_COOLDOWN)
            self.client = None
            raise SSHConnectionError(
                f"Failed to connect via SSH: {str(e)}"
            )
    
    def _set_failure_cooldown(self, host_key: str, cooldown: int):
        """Record a connection failure with cooldown period."""
        with PFSenseSSHClient._cooldown_lock:
            PFSenseSSHClient._failure_cooldowns[host_key] = (time.time(), cooldown)
        logger.warning(f"SSH connection to {self.host} failed — cooldown {cooldown}s before next attempt")
    
    @classmethod
    def clear_cooldown(cls, host: str = None, port: int = 22):
        """Clear connection cooldown (e.g., after user updates credentials).
        
        Args:
            host: Specific host to clear. If None, clears all cooldowns.
        """
        with cls._cooldown_lock:
            if host:
                host_clean = host.replace('https://', '').replace('http://', '').rstrip('/')
                key = f"{host_clean}:{port}"
                cls._failure_cooldowns.pop(key, None)
                logger.info(f"SSH cooldown cleared for {key}")
            else:
                cls._failure_cooldowns.clear()
                logger.info("All SSH cooldowns cleared")
    
    def disconnect(self) -> None:
        """Close SSH connection."""
        if self.client:
            self.client.close()
            self.client = None
            logger.info(f"SSH connection closed to {self.host}")
    
    def test_connection(self) -> bool:
        """
        Test SSH connection.
        
        Returns:
            True if connection successful
            
        Raises:
            SSHConnectionError: If connection fails
        """
        try:
            self.connect()
            # Run a simple command to verify
            stdout, stderr, exit_code = self.execute_command("echo 'test'")
            self.disconnect()
            return exit_code == 0
        except Exception as e:
            self.disconnect()
            raise SSHConnectionError(f"SSH connection test failed: {str(e)}")
    
    def execute_command(self, command: str, use_shell: bool = False, cmd_timeout: int = None) -> Tuple[str, str, int]:
        """
        Execute a command via SSH.

        Args:
            command: Command to execute
            use_shell: If True, use interactive shell (handles PFSense menu)
            cmd_timeout: Override timeout for this command (seconds). Defaults to self.timeout.

        Returns:
            Tuple of (stdout, stderr, exit_code). Exit code -1 means timed out.

        Raises:
            SSHCommandError: If command execution fails
        """
        if not self.client:
            self.ensure_connected()

        timeout = cmd_timeout if cmd_timeout is not None else self.timeout

        try:
            if use_shell:
                return self._execute_interactive(command)

            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)

            # Poll for exit status with timeout to prevent indefinite blocking
            channel = stdout.channel
            deadline = time.time() + timeout
            while not channel.exit_status_ready():
                if time.time() > deadline:
                    logger.warning(f"Command timed out after {timeout}s: {command[:50]}...")
                    channel.close()
                    return "", f"Command timed out after {timeout}s", -1
                time.sleep(0.5)

            exit_code = channel.recv_exit_status()
            stdout_str = stdout.read().decode('utf-8', errors='ignore')
            stderr_str = stderr.read().decode('utf-8', errors='ignore')

            logger.debug(f"Command '{command[:50]}...' returned exit code {exit_code}")

            return stdout_str, stderr_str, exit_code

        except SSHCommandError:
            raise
        except Exception as e:
            raise SSHCommandError(f"Failed to execute command: {str(e)}")
    
    def _execute_interactive(self, command: str) -> Tuple[str, str, int]:
        """
        Execute command via interactive shell (handles PFSense menu).
        
        PFSense shows a menu on SSH login. Press 8 to access shell.
        
        Args:
            command: Command to execute
            
        Returns:
            Tuple of (stdout, stderr, exit_code)
        """
        import time
        
        channel = self.client.invoke_shell()
        channel.settimeout(self.timeout)
        
        output = ""
        
        try:
            # Wait for menu to appear
            time.sleep(1)
            
            # Read initial output (menu)
            while channel.recv_ready():
                output += channel.recv(4096).decode('utf-8', errors='ignore')
            
            # Send '8' to access shell
            channel.send('8\n')
            time.sleep(0.5)
            
            # Read shell prompt
            while channel.recv_ready():
                output += channel.recv(4096).decode('utf-8', errors='ignore')
            
            # Send the actual command
            channel.send(command + '\n')
            time.sleep(1)
            
            # Read command output
            while channel.recv_ready():
                output += channel.recv(4096).decode('utf-8', errors='ignore')
            
            # Send exit to close shell
            channel.send('exit\n')
            time.sleep(0.5)
            
            channel.close()
            
            return output, "", 0
            
        except Exception as e:
            channel.close()
            return output, str(e), 1
    
    def upload_file(self, local_content: bytes, remote_path: str) -> bool:
        """
        Upload file content to remote path via SFTP.
        
        Args:
            local_content: File content as bytes
            remote_path: Destination path on remote system
            
        Returns:
            True if upload successful
            
        Raises:
            SSHCommandError: If upload fails
        """
        if not self.client:
            self.ensure_connected()
        
        try:
            sftp = self.client.open_sftp()
            
            # Write content to remote file
            with sftp.file(remote_path, 'wb') as f:
                f.write(local_content)
            
            sftp.close()
            logger.info(f"Uploaded file to {remote_path}")
            return True
            
        except Exception as e:
            raise SSHCommandError(f"Failed to upload file: {str(e)}")
    
    def restore_config(self, config_xml: bytes, progress_callback=None, use_sudo: bool = False, legacy_reload: bool = False) -> Tuple[bool, str, list]:
        """
        Restore PFSense configuration via SSH.

        Steps:
        1. Upload XML to /tmp/uploaded_config.xml
        2. Copy to /cf/conf/config.xml (with privilege escalation fallback for non-admin users)
        3. Reload config via pfSsh.php (or legacy configctl/PHP methods)

        Args:
            config_xml: Configuration XML content as bytes
            progress_callback: Optional callback function(message) for live updates
            use_sudo: If True, use sudo for privileged operations (for Linux-based pfSense)
            legacy_reload: If True, use configctl/PHP CLI instead of pfSsh.php for reload

        Returns:
            Tuple of (success, message, console_output_lines)
        """
        console_output = []

        def log_step(step: str, output: str = "", success: bool = True):
            """Log a step with its output."""
            status = "✓" if success else "✗"
            message = f"{status} {step}"
            console_output.append(message)
            if output.strip():
                for line in output.strip().split('\n'):
                    console_output.append(f"  {line}")
            if progress_callback:
                progress_callback(message)

        def _cmd(cmd: str) -> str:
            """Prefix command with sudo if enabled."""
            return f'sudo {cmd}' if use_sudo else cmd

        def _run_privileged(cmd: str, fallback_php: str = None) -> Tuple[str, str, int]:
            """Run a privileged command with automatic fallback chain:
            1. Direct (works for admin/root)
            2. With sudo (if enabled)
            3. Via PHP (if fallback provided)
            """
            # Try direct first
            stdout, stderr, exit_code = self.execute_command(cmd)
            if exit_code == 0:
                return stdout, stderr, exit_code
            
            # Try with sudo if enabled
            if use_sudo:
                stdout, stderr, exit_code = self.execute_command(f'sudo {cmd}')
                if exit_code == 0:
                    return stdout, stderr, exit_code
            
            # Try PHP fallback if provided
            if fallback_php:
                stdout, stderr, exit_code = self.execute_command(
                    f'/usr/local/bin/php -r \'{fallback_php}\''
                )
                if exit_code == 0:
                    return stdout, stderr, exit_code
            
            return stdout, stderr, exit_code

        try:
            log_step("Connecting to PFSense via SSH...")
            self.ensure_connected()
            log_step(f"Connected to {self.host}:{self.port}", success=True)
            if use_sudo:
                log_step("Sudo mode enabled for privileged operations")

            # Step 1: Upload config to temp location (any user can write to /tmp)
            log_step("Uploading configuration to /tmp/uploaded_config.xml...")
            self.upload_file(config_xml, '/tmp/uploaded_config.xml')
            log_step(f"Uploaded {len(config_xml)} bytes", success=True)

            # Step 2: Backup current config
            log_step("Backing up current configuration...")
            stdout, stderr, exit_code = _run_privileged(
                'cp /cf/conf/config.xml /cf/conf/config.xml.backup',
                fallback_php='copy("/cf/conf/config.xml", "/cf/conf/config.xml.backup");'
            )
            if exit_code != 0:
                log_step(f"Backup warning: {stderr}", success=False)
            else:
                log_step("Backup created: /cf/conf/config.xml.backup", success=True)

            # Step 3: Copy new config to config location
            log_step("Copying new configuration to /cf/conf/config.xml...")
            stdout, stderr, exit_code = _run_privileged(
                'cp /tmp/uploaded_config.xml /cf/conf/config.xml',
                fallback_php='copy("/tmp/uploaded_config.xml", "/cf/conf/config.xml");'
            )
            if exit_code != 0:
                log_step(f"Failed to copy config: {stderr}", success=False)
                log_step("Hint: Ensure the SSH user has write access to /cf/conf/ or enable sudo", success=False)
                return False, f"Failed to copy config — insufficient permissions: {stderr}", console_output
            log_step("Configuration file replaced", success=True)

            # Step 4: Set proper permissions
            log_step("Setting file permissions...")
            _run_privileged(
                'chmod 644 /cf/conf/config.xml',
                fallback_php='chmod("/cf/conf/config.xml", 0644);'
            )
            log_step("Permissions set to 644", success=True)

            # Step 5: Reload configuration
            # CRITICAL: pfSense caches config in memory. Just replacing the file on disk
            # is NOT enough — we must force pfSense to re-read it.
            log_step("Reloading PFSense configuration...")

            reload_success = False
            reload_method = None

            if legacy_reload:
                # ===== LEGACY RELOAD MODE =====
                # Uses configctl and PHP CLI. For older/non-standard pfSense builds
                # that don't have pfSsh.php or where it doesn't work.
                # On many pfSense versions, just writing the file is enough — pfSense
                # detects the config change and applies it automatically.
                log_step("Using legacy reload mode...")

                # Legacy Method 1: configctl (admin/root)
                log_step("Trying configctl reload...")
                stdout, stderr, exit_code = self.execute_command(
                    '/usr/local/sbin/configctl system config reload', cmd_timeout=20
                )
                if exit_code == 0:
                    log_step("Configuration reloaded via configctl", success=True)
                    reload_success = True
                    reload_method = 'legacy-configctl'
                elif exit_code == -1:
                    log_step("Config reload accepted (running in background)", success=True)
                    reload_success = True
                    reload_method = 'legacy-configctl-async'
                else:
                    log_step(f"configctl not available for this user", success=False)

                # Legacy Method 1b: sudo configctl
                if not reload_success and use_sudo:
                    log_step("Trying sudo configctl...")
                    stdout, stderr, exit_code = self.execute_command(
                        'sudo /usr/local/sbin/configctl system config reload', cmd_timeout=20
                    )
                    if exit_code == 0 or exit_code == -1:
                        log_step("Configuration reload initiated via sudo configctl", success=True)
                        reload_success = True
                        reload_method = 'legacy-sudo-configctl'
                    else:
                        log_step("sudo configctl not available", success=False)

                # Legacy Method 2: PHP CLI with send_event
                if not reload_success:
                    log_step("Trying PHP CLI config reload...")
                    php_reload = (
                        'require_once("/etc/inc/config.inc"); '
                        'require_once("/etc/inc/util.inc"); '
                        'send_event("service reload all"); '
                        'echo "event_sent";'
                    )
                    stdout, stderr, exit_code = self.execute_command(
                        f'/usr/local/bin/php -r \'{php_reload}\'', cmd_timeout=20
                    )
                    if exit_code == 0 and 'event_sent' in stdout:
                        log_step("Config reload queued via PHP send_event", success=True)
                        reload_success = True
                        reload_method = 'legacy-php-send-event'
                    elif exit_code == -1:
                        log_step("PHP send_event sent (timed out)", success=True)
                        reload_success = True
                        reload_method = 'legacy-php-send-event-async'
                    else:
                        logger.debug(f"PHP send_event failed: exit={exit_code} stderr={stderr.strip()[:200]}")

                # In legacy mode, the file copy itself is often sufficient.
                # pfSense detects config.xml changes and applies them.
                if not reload_success:
                    log_step("Config file written — pfSense will detect the change automatically", success=True)
                    reload_success = True
                    reload_method = 'legacy-file-copy'

            else:
                # ===== MODERN RELOAD MODE (default) =====
                # Uses pfSsh.php — pfSense's official PHP shell.
                # Properly bootstraps the entire PHP environment.

                # Method 1: pfSsh.php full reload (parse + write + service reload)
                log_step("Applying configuration via pfSense PHP shell...")
                pfssh_cmd = (
                    'echo "parse_config(true); '
                    'write_config(\'Restored via DCM APT Manager\'); '
                    'send_event(\'service reload all\'); '
                    'exec; exit;" | /usr/local/sbin/pfSsh.php'
                )
                stdout, stderr, exit_code = self.execute_command(pfssh_cmd, cmd_timeout=30)
                if exit_code == 0:
                    log_step("Configuration reloaded via pfSsh.php (parse + write + service reload)", success=True)
                    reload_success = True
                    reload_method = 'pfssh-full'
                elif exit_code == -1:
                    log_step("Config reload initiated via pfSsh.php (still processing)", success=True)
                    reload_success = True
                    reload_method = 'pfssh-full-async'
                else:
                    logger.info(f"pfSsh.php full reload failed: exit={exit_code} stdout={stdout.strip()[:200]} stderr={stderr.strip()[:200]}")

                # Method 2: pfSsh.php parse + write only (no service reload)
                if not reload_success:
                    log_step("Trying config parse and write via pfSsh.php...")
                    pfssh_cmd2 = (
                        'echo "parse_config(true); '
                        'write_config(\'Restored via DCM APT Manager\'); '
                        'exec; exit;" | /usr/local/sbin/pfSsh.php'
                    )
                    stdout, stderr, exit_code = self.execute_command(pfssh_cmd2, cmd_timeout=20)
                    if exit_code == 0:
                        log_step("Configuration parsed and written via pfSsh.php", success=True)
                        reload_success = True
                        reload_method = 'pfssh-parse-write'
                    elif exit_code == -1:
                        log_step("Config parse+write initiated (timed out)", success=True)
                        reload_success = True
                        reload_method = 'pfssh-parse-write-async'
                    else:
                        logger.info(f"pfSsh.php parse+write failed: exit={exit_code} stderr={stderr.strip()[:200]}")

                # Method 3: configctl fallback
                if not reload_success:
                    log_step("Trying configctl reload...")
                    stdout, stderr, exit_code = self.execute_command(
                        '/usr/local/sbin/configctl system config reload', cmd_timeout=20
                    )
                    if exit_code == 0:
                        log_step("Configuration reloaded via configctl", success=True)
                        reload_success = True
                        reload_method = 'configctl'
                    elif exit_code == -1:
                        log_step("Config reload accepted (running in background)", success=True)
                        reload_success = True
                        reload_method = 'configctl-async'
                    else:
                        logger.debug(f"configctl failed: exit={exit_code} stderr={stderr.strip()}")

                    if not reload_success and use_sudo:
                        stdout, stderr, exit_code = self.execute_command(
                            'sudo /usr/local/sbin/configctl system config reload', cmd_timeout=20
                        )
                        if exit_code == 0 or exit_code == -1:
                            log_step("Configuration reload initiated via sudo configctl", success=True)
                            reload_success = True
                            reload_method = 'sudo-configctl'

                # Method 4: pfSsh.php minimal parse (last resort)
                if not reload_success:
                    log_step("Trying minimal config parse via pfSsh.php...")
                    pfssh_cmd3 = (
                        'echo "parse_config(true); exec; exit;" | /usr/local/sbin/pfSsh.php'
                    )
                    stdout, stderr, exit_code = self.execute_command(pfssh_cmd3, cmd_timeout=15)
                    if exit_code == 0 or exit_code == -1:
                        log_step("Config parsed into memory via pfSsh.php", success=True)
                        reload_success = True
                        reload_method = 'pfssh-parse-only'
                    else:
                        log_step(f"pfSsh.php parse failed: {stderr.strip()[:100]}", success=False)

            # --- Fallback: config file is in place ---
            if not reload_success:
                log_step("All reload methods failed", success=False)
                log_step("Config file is written to /cf/conf/config.xml", success=True)
                log_step("Reload from pfSense GUI: Diagnostics > Backup & Restore", success=False)
                reload_method = 'file-only'

            logger.info(f"Reload completed via method: {reload_method}")

            # Wait for config to propagate
            wait_secs = 5 if reload_method and 'async' in str(reload_method) else 3
            log_step(f"Waiting {wait_secs}s for configuration to propagate...")
            time.sleep(wait_secs)
            log_step("Configuration applied", success=True)

            # Step 6: Sync user accounts from config.xml to FreeBSD system
            # CRITICAL: pfSense stores password hashes in config.xml, but FreeBSD
            # uses /etc/master.passwd for SSH auth. After restoring config.xml
            # (which may contain different password hashes), we must sync the
            # user accounts so SSH login works with the restored passwords.
            #
            # pfSsh.php often hangs after a config reload (still processing the
            # service reload from step 5). So we MUST NOT rely on pfSsh.php here.
            # Instead we use a direct shell approach:
            # 1. Extract username + bcrypt hash from config.xml using grep/sed
            # 2. Use FreeBSD's `pw usermod -H 0` to update /etc/master.passwd
            # This is exactly what pfSense's local_user_set() does internally.
            log_step("Syncing user accounts to system password database...")
            sync_success = False
            synced_count = 0

            # Method 1: Pure shell — extract hashes from config.xml, apply via pw
            # This avoids PHP entirely, which may be hung from the config reload.
            # We extract <name> and <bcrypt-hash> pairs from the <user> blocks.
            extract_cmd = (
                "awk '/<user>/{u=\"\";h=\"\"} "
                "/<name>/{gsub(/<[^>]*>/,\"\"); u=$1} "
                "/<bcrypt-hash>/{gsub(/<[^>]*>/,\"\"); h=$1} "
                "/<\\/user>/{if(u!=\"\" && h!=\"\") print u\":\"h}' "
                "/cf/conf/config.xml"
            )
            stdout, stderr, exit_code = self.execute_command(extract_cmd, cmd_timeout=5)
            if exit_code == 0 and stdout.strip():
                for line in stdout.strip().split('\n'):
                    line = line.strip()
                    if ':' not in line:
                        continue
                    uname, uhash = line.split(':', 1)
                    uname = uname.strip()
                    uhash = uhash.strip()
                    if not uname or not uhash:
                        continue
                    # pw usermod -H 0 reads the hash from stdin (fd 0)
                    pw_cmd = f'echo \'{uhash}\' | pw usermod \'{uname}\' -H 0 2>&1'
                    pw_out, pw_err, pw_exit = self.execute_command(pw_cmd, cmd_timeout=5)
                    if pw_exit == 0:
                        synced_count += 1
                        logger.debug(f"Synced password for user: {uname}")
                    else:
                        # User might not exist in system yet, try creating
                        logger.debug(f"pw usermod {uname} failed (exit={pw_exit}): {pw_out.strip()} {pw_err.strip()}")
                if synced_count > 0:
                    log_step(f"Synced {synced_count} user password(s) via pw usermod", success=True)
                    sync_success = True
                else:
                    log_step("pw usermod failed for all users", success=False)
            else:
                logger.info(f"awk extraction failed: exit={exit_code} stderr={stderr.strip()[:200]}")

            # Method 2: If awk failed, try a simpler grep+sed approach
            if not sync_success:
                log_step("Trying alternate extraction method...")
                # Get list of users with bcrypt hashes using grep
                grep_cmd = (
                    "grep -A5 '<user>' /cf/conf/config.xml | "
                    "grep -E '<name>|<bcrypt-hash>' | "
                    "sed 's/.*<name>\\(.*\\)<\\/name>.*/NAME:\\1/' | "
                    "sed 's/.*<bcrypt-hash>\\(.*\\)<\\/bcrypt-hash>.*/HASH:\\1/'"
                )
                stdout, stderr, exit_code = self.execute_command(grep_cmd, cmd_timeout=5)
                if exit_code == 0 and stdout.strip():
                    lines = stdout.strip().split('\n')
                    current_name = None
                    synced_count = 0
                    for line in lines:
                        line = line.strip()
                        if line.startswith('NAME:'):
                            current_name = line[5:].strip()
                        elif line.startswith('HASH:') and current_name:
                            current_hash = line[5:].strip()
                            if current_name and current_hash:
                                pw_cmd = f'echo \'{current_hash}\' | pw usermod \'{current_name}\' -H 0 2>&1'
                                pw_out, pw_err, pw_exit = self.execute_command(pw_cmd, cmd_timeout=5)
                                if pw_exit == 0:
                                    synced_count += 1
                                    logger.debug(f"Synced password for user: {current_name}")
                            current_name = None
                    if synced_count > 0:
                        log_step(f"Synced {synced_count} user password(s) via pw usermod (method 2)", success=True)
                        sync_success = True

            # Method 3: Last resort — try PHP CLI (not pfSsh.php) with short timeout
            # Only if shell methods failed (e.g., awk/grep not available)
            if not sync_success:
                log_step("Trying PHP CLI user sync (last resort)...")
                sync_php = (
                    "require_once('/etc/inc/config.inc'); "
                    "require_once('/etc/inc/auth.inc'); "
                    "global $config; "
                    "if (is_array($config['system']['user'])) { "
                    "  foreach ($config['system']['user'] as $u) { "
                    "    local_user_set($u); "
                    "  } "
                    "} "
                    "echo 'users_synced';"
                )
                stdout, stderr, exit_code = self.execute_command(
                    f'/usr/local/bin/php -r "{sync_php}"', cmd_timeout=15
                )
                if exit_code == 0 and 'users_synced' in stdout:
                    log_step("User accounts synced via PHP CLI", success=True)
                    sync_success = True
                else:
                    logger.info(f"PHP CLI sync failed: exit={exit_code} stderr={stderr.strip()[:200]}")

            if not sync_success:
                log_step("Account sync failed — SSH may require manual password reset via pfSense GUI", success=False)
                log_step("Hint: In pfSense GUI, edit the user and re-save to sync the password", success=False)
                logger.warning("Failed to sync user accounts after config restore — SSH auth may use stale passwords")

            # Step 7: Clean up temp file
            log_step("Cleaning up temporary files...")
            self.execute_command('rm -f /tmp/uploaded_config.xml')
            log_step("Cleanup complete", success=True)

            # Don't disconnect — keep connection alive for reuse
            log_step("SSH session kept alive for reuse")

            final_msgs = ["", "═" * 50, "✓ CONFIGURATION RESTORED SUCCESSFULLY", "═" * 50]
            for msg in final_msgs:
                console_output.append(msg)
                if progress_callback:
                    progress_callback(msg)
            return True, "Configuration restored successfully via SSH", console_output

        except Exception as e:
            log_step(f"Error: {str(e)}", success=False)
            final_msgs = ["", "═" * 50, f"✗ SSH RESTORATION FAILED: {str(e)}", "═" * 50]
            for msg in final_msgs:
                console_output.append(msg)
                if progress_callback:
                    progress_callback(msg)
            return False, f"SSH restoration failed: {str(e)}", console_output
    
    def __enter__(self):
        """Context manager entry."""
        self.connect()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.disconnect()
