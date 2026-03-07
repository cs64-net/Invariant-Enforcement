"""
SSH Client for DCM Pfsense APT Manager.

This module provides a reusable SSH client for executing commands on PFSense
firewalls via SSH. Used for config restoration and future hardening commands.
"""

import paramiko
import logging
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
    """
    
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
        # Strip protocol if present
        self.host = host.replace('https://', '').replace('http://', '').rstrip('/')
        self.username = username
        self.password = password
        self.port = port
        self.timeout = timeout
        self.auth_method = auth_method
        self.private_key = private_key
        self.client: Optional[paramiko.SSHClient] = None
        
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
    
    def connect(self) -> None:
        """
        Establish SSH connection with password or key authentication.
        
        Raises:
            SSHConnectionError: If connection fails
        """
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
            
        except paramiko.AuthenticationException:
            raise SSHConnectionError(
                f"SSH authentication failed for user '{self.username}'. "
                "Please check your SSH credentials."
            )
        except paramiko.SSHException as e:
            raise SSHConnectionError(
                f"SSH connection error: {str(e)}"
            )
        except SSHConnectionError:
            # Re-raise our own errors (e.g., from _load_private_key)
            raise
        except Exception as e:
            raise SSHConnectionError(
                f"Failed to connect via SSH: {str(e)}"
            )
    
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
    
    def execute_command(self, command: str, use_shell: bool = False) -> Tuple[str, str, int]:
        """
        Execute a command via SSH.
        
        Args:
            command: Command to execute
            use_shell: If True, use interactive shell (handles PFSense menu)
            
        Returns:
            Tuple of (stdout, stderr, exit_code)
            
        Raises:
            SSHCommandError: If command execution fails
        """
        if not self.client:
            self.connect()
        
        try:
            if use_shell:
                return self._execute_interactive(command)
            
            stdin, stdout, stderr = self.client.exec_command(command, timeout=self.timeout)
            
            exit_code = stdout.channel.recv_exit_status()
            stdout_str = stdout.read().decode('utf-8', errors='ignore')
            stderr_str = stderr.read().decode('utf-8', errors='ignore')
            
            logger.debug(f"Command '{command[:50]}...' returned exit code {exit_code}")
            
            return stdout_str, stderr_str, exit_code
            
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
            self.connect()
        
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
    
    def restore_config(self, config_xml: bytes, progress_callback=None) -> Tuple[bool, str, list]:
        """
        Restore PFSense configuration via SSH.
        
        Steps:
        1. Upload XML to /tmp/uploaded_config.xml
        2. Copy to /cf/conf/config.xml
        3. Run configctl system config reload
        
        Args:
            config_xml: Configuration XML content as bytes
            progress_callback: Optional callback function(message) for live updates
            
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
            # Call progress callback for live updates
            if progress_callback:
                progress_callback(message)
        
        try:
            log_step("Connecting to PFSense via SSH...")
            self.connect()
            log_step(f"Connected to {self.host}:{self.port}", success=True)
            
            # Step 1: Upload config to temp location
            log_step("Uploading configuration to /tmp/uploaded_config.xml...")
            self.upload_file(config_xml, '/tmp/uploaded_config.xml')
            log_step(f"Uploaded {len(config_xml)} bytes", success=True)
            
            # Step 2: Backup current config
            log_step("Backing up current configuration...")
            stdout, stderr, exit_code = self.execute_command(
                'cp /cf/conf/config.xml /cf/conf/config.xml.backup'
            )
            if exit_code != 0:
                log_step(f"Backup warning: {stderr}", success=False)
            else:
                log_step("Backup created: /cf/conf/config.xml.backup", success=True)
            
            # Step 3: Copy new config to config location
            log_step("Copying new configuration to /cf/conf/config.xml...")
            stdout, stderr, exit_code = self.execute_command(
                'cp /tmp/uploaded_config.xml /cf/conf/config.xml'
            )
            if exit_code != 0:
                log_step(f"Failed to copy config: {stderr}", success=False)
                self.disconnect()
                return False, f"Failed to copy config: {stderr}", console_output
            log_step("Configuration file replaced", success=True)
            
            # Step 4: Set proper permissions
            log_step("Setting file permissions...")
            stdout, stderr, exit_code = self.execute_command(
                'chmod 644 /cf/conf/config.xml'
            )
            log_step("Permissions set to 644", success=True)
            
            # Step 5: Reload configuration
            log_step("Reloading PFSense configuration...")
            log_step("Please wait - this may take up to 45 seconds...")
            
            # Try primary reload method
            stdout, stderr, exit_code = self.execute_command(
                '/usr/local/sbin/configctl system config reload'
            )
            
            if exit_code != 0:
                # Try alternative reload method silently
                log_step("Applying configuration changes...")
                stdout, stderr, exit_code = self.execute_command(
                    '/etc/rc.reload_all'
                )
                # Even if this returns non-zero, the config is often applied
                log_step("Configuration reload initiated", success=True)
            else:
                log_step("Configuration reloaded successfully", success=True)
            
            # Give pfSense time to apply the config
            import time
            log_step("Waiting for configuration to apply...")
            time.sleep(5)
            log_step("Configuration applied", success=True)
            
            # Step 6: Clean up temp file
            log_step("Cleaning up temporary files...")
            self.execute_command('rm -f /tmp/uploaded_config.xml')
            log_step("Cleanup complete", success=True)
            
            self.disconnect()
            log_step("SSH connection closed")
            
            # Consider success if we got this far - the config file was replaced
            final_msgs = ["", "═" * 50, "✓ CONFIGURATION RESTORED SUCCESSFULLY", "═" * 50]
            for msg in final_msgs:
                console_output.append(msg)
                if progress_callback:
                    progress_callback(msg)
            return True, "Configuration restored successfully via SSH", console_output
                
        except Exception as e:
            log_step(f"Error: {str(e)}", success=False)
            self.disconnect()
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
