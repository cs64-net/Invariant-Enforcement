"""
Settings Manager for DCM Pfsense APT Manager.

This module provides the SettingsManager class for managing application
configuration and user preferences with encrypted credential storage.
"""

import json
import base64
import os
import sys
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass, asdict
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import logging

# Platform-specific file locking
if sys.platform == 'win32':
    import msvcrt
else:
    import fcntl

logger = logging.getLogger(__name__)


@dataclass
class Settings:
    """Application settings data class."""
    pfsense_host: str = ""
    pfsense_username: str = ""
    pfsense_password: str = ""  # Encrypted at rest
    enforcement_enabled: bool = False
    scan_frequency_seconds: int = 60
    enforcement_frequency_seconds: int = 300
    web_interface_port: int = 5000
    web_interface_username: str = "admin"
    web_interface_password: str = ""  # Hashed
    baseline_id: str = "latest"
    # Enforcement method settings
    enforcement_method: str = "ssh"  # "ssh" (default), "web", or "api"
    ssh_username: str = ""
    ssh_password: str = ""  # Encrypted at rest
    ssh_port: int = 22
    api_warning_acknowledged: bool = False
    # Syslog settings
    syslog_enabled: bool = False
    syslog_host: str = ""
    syslog_port: int = 514
    syslog_level: str = "info"  # info, warning, critical
    # Sound settings
    sound_enabled: bool = False  # Sound alerts for drift/enforcement (off by default)
    # Central dashboard baseline sound alerts (independent of per-firewall sound_enabled)
    central_baseline_sound_enabled: bool = True
    # Configuration monitoring settings (independent of session monitoring)
    config_monitoring_enabled: bool = False  # Enable config scanning and change detection
    # Session monitoring settings
    session_monitor_enabled: bool = False
    session_monitor_frequency: int = 60  # seconds
    session_monitor_exclude_ip: str = ""  # Tool IP to exclude from alerts
    session_monitor_sound: bool = True  # Play sound on new session
    session_monitor_notifications: bool = True  # Show notification modals on new session
    # Session enforcement settings
    session_enforce_ssh: bool = False  # Enable SSH session enforcement
    session_enforce_web: bool = False  # Enable Web session enforcement
    session_full_lockdown: bool = False  # Block on ALL ports when blocking
    # Trusted IP list for session monitoring
    trusted_ips: str = ""  # Comma-separated list of trusted IPs (won't trigger alerts)
    # SSH authentication settings
    ssh_auth_method: str = "password"  # "password" or "key"
    ssh_private_key: str = ""  # Private key content (encrypted)
    ssh_sudo_enabled: bool = False  # Use sudo for privileged SSH operations (Linux-based pfSense)
    ssh_keep_alive: bool = False  # Keep SSH connection alive even when enforcement is disabled
    ssh_legacy_reload: bool = False  # Use legacy reload methods (configctl/PHP) instead of pfSsh.php
    # Concurrency settings
    max_workers: int = 4  # Maximum worker threads (1-32)
    max_queue_size: int = 100  # Maximum task queue size (10-1000)
    task_timeout: int = 300  # Task timeout in seconds (30-3600)
    max_task_history: int = 3000  # Max completed tasks to keep (100-10000)
    # Health check settings
    health_check_interval: int = 30  # Health check interval in seconds (10-600)
    health_check_ssh_cooldown: int = 60  # SSH cooldown period in seconds (10-600)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Settings':
        """Create Settings from dictionary."""
        return cls(**{k: v for k, v in data.items() if k in cls.__annotations__})


class SettingsValidationError(Exception):
    """Raised when settings validation fails."""
    pass


class SettingsManager:
    """
    Manages application configuration and user preferences.
    
    Handles loading, saving, and validation of settings with
    encryption for sensitive credentials.
    """
    
    # Minimum scan frequency (30 seconds as per requirements)
    MIN_SCAN_FREQUENCY = 30
    
    def __init__(self, config_file: str):
        """
        Initialize Settings Manager.
        
        Args:
            config_file: Path to configuration file
        """
        self.config_file = Path(config_file)
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        
        # Initialize encryption key
        self._init_encryption_key()
        
        logger.info(f"Initialized SettingsManager with config at {self.config_file}")
    
    def _init_encryption_key(self):
        """Initialize or load encryption key for credential encryption."""
        key_file = self.config_file.parent / ".encryption_key"
        
        if key_file.exists():
            # Load existing key
            with open(key_file, 'rb') as f:
                self.encryption_key = f.read()
        else:
            # Generate new key
            self.encryption_key = Fernet.generate_key()
            with open(key_file, 'wb') as f:
                f.write(self.encryption_key)
            # Secure the key file
            key_file.chmod(0o600)
        
        self.cipher = Fernet(self.encryption_key)
    
    def load_settings(self) -> Settings:
        """
        Load settings from configuration file.
        
        Returns:
            Settings object with defaults if file doesn't exist
        """
        if not self.config_file.exists():
            logger.info("Config file not found, using defaults")
            return Settings()
        
        try:
            with open(self.config_file, 'r') as f:
                # Acquire shared (read) lock
                if sys.platform == 'win32':
                    msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    fcntl.flock(f.fileno(), fcntl.LOCK_SH)
                try:
                    data = json.load(f)
                finally:
                    if sys.platform == 'win32':
                        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            
            # Decrypt sensitive fields
            if 'pfsense' in data and 'password_encrypted' in data['pfsense']:
                encrypted_password = data['pfsense']['password_encrypted']
                if encrypted_password:
                    data['pfsense']['password'] = self._decrypt_password(encrypted_password)
                else:
                    data['pfsense']['password'] = ""
            
            # Flatten nested structure for Settings dataclass
            flat_data = {}
            if 'pfsense' in data:
                flat_data['pfsense_host'] = data['pfsense'].get('host', '')
                flat_data['pfsense_username'] = data['pfsense'].get('username', '')
                flat_data['pfsense_password'] = data['pfsense'].get('password', '')
            
            if 'monitoring' in data:
                flat_data['enforcement_enabled'] = data['monitoring'].get('enforcement_enabled', False)
                flat_data['scan_frequency_seconds'] = data['monitoring'].get('scan_frequency_seconds', 60)
                flat_data['enforcement_frequency_seconds'] = data['monitoring'].get('enforcement_frequency_seconds', 300)
            
            if 'web_interface' in data:
                flat_data['web_interface_port'] = data['web_interface'].get('port', 5000)
                flat_data['web_interface_username'] = data['web_interface'].get('username', 'admin')
                flat_data['web_interface_password'] = data['web_interface'].get('password_hash', '')
            
            # Enforcement method settings
            if 'enforcement' in data:
                # Get method with validation - default to 'ssh' if invalid
                method = data['enforcement'].get('method', 'ssh')
                if method not in ('web', 'ssh', 'api'):
                    method = 'ssh'
                flat_data['enforcement_method'] = method
                flat_data['ssh_username'] = data['enforcement'].get('ssh_username', '')
                if data['enforcement'].get('ssh_password_encrypted'):
                    flat_data['ssh_password'] = self._decrypt_password(
                        data['enforcement']['ssh_password_encrypted']
                    )
                else:
                    flat_data['ssh_password'] = ''
                flat_data['ssh_port'] = data['enforcement'].get('ssh_port', 22)
                flat_data['api_warning_acknowledged'] = data['enforcement'].get('api_warning_acknowledged', False)
            else:
                # No enforcement section - use defaults
                flat_data['enforcement_method'] = 'ssh'
            
            # Syslog settings
            if 'syslog' in data:
                flat_data['syslog_enabled'] = data['syslog'].get('enabled', False)
                flat_data['syslog_host'] = data['syslog'].get('host', '')
                flat_data['syslog_port'] = data['syslog'].get('port', 514)
                flat_data['syslog_level'] = data['syslog'].get('level', 'info')
            
            # Sound settings
            if 'sound' in data:
                flat_data['sound_enabled'] = data['sound'].get('enabled', False)
                flat_data['central_baseline_sound_enabled'] = data['sound'].get('central_baseline_alerts_enabled', True)
            
            # Config monitoring settings
            if 'config_monitoring' in data:
                flat_data['config_monitoring_enabled'] = data['config_monitoring'].get('enabled', False)
            else:
                flat_data['config_monitoring_enabled'] = False
            
            # Session monitoring settings
            if 'session_monitor' in data:
                flat_data['session_monitor_enabled'] = data['session_monitor'].get('enabled', False)
                flat_data['session_monitor_frequency'] = data['session_monitor'].get('frequency', 60)
                flat_data['session_monitor_exclude_ip'] = data['session_monitor'].get('exclude_ip', '')
                flat_data['session_monitor_sound'] = data['session_monitor'].get('sound_enabled', True)
                flat_data['session_monitor_notifications'] = data['session_monitor'].get('notifications_enabled', True)
                # Session enforcement settings (with defaults for backward compatibility)
                flat_data['session_enforce_ssh'] = data['session_monitor'].get('enforce_ssh', False)
                flat_data['session_enforce_web'] = data['session_monitor'].get('enforce_web', False)
                flat_data['session_full_lockdown'] = data['session_monitor'].get('full_lockdown', False)
                # Trusted IPs list
                flat_data['trusted_ips'] = data['session_monitor'].get('trusted_ips', '')
            
            # SSH authentication settings (with defaults for backward compatibility)
            if 'enforcement' in data:
                flat_data['ssh_auth_method'] = data['enforcement'].get('ssh_auth_method', 'password')
                flat_data['ssh_sudo_enabled'] = data['enforcement'].get('ssh_sudo_enabled', False)
                flat_data['ssh_keep_alive'] = data['enforcement'].get('ssh_keep_alive', False)
                flat_data['ssh_legacy_reload'] = data['enforcement'].get('ssh_legacy_reload', False)
                # Decrypt ssh_private_key if present
                if data['enforcement'].get('ssh_private_key_encrypted'):
                    flat_data['ssh_private_key'] = self._decrypt_password(
                        data['enforcement']['ssh_private_key_encrypted']
                    )
                else:
                    flat_data['ssh_private_key'] = ''
            
            flat_data['baseline_id'] = data.get('baseline_id', 'latest')
            
            # Concurrency settings
            if 'concurrency' in data:
                flat_data['max_workers'] = data['concurrency'].get('max_workers', 4)
                flat_data['max_queue_size'] = data['concurrency'].get('max_queue_size', 100)
                flat_data['task_timeout'] = data['concurrency'].get('task_timeout', 300)
                flat_data['max_task_history'] = data['concurrency'].get('max_task_history', 3000)
            
            # Health check settings
            if 'health_check' in data:
                flat_data['health_check_interval'] = data['health_check'].get('interval', 30)
                flat_data['health_check_ssh_cooldown'] = data['health_check'].get('ssh_cooldown', 60)
            
            settings = Settings.from_dict(flat_data)
            
            # Validate settings
            self._validate_settings(settings)
            
            logger.info("Successfully loaded settings")
            return settings
            
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse config file: {e}")
            logger.warning("Using default settings")
            return Settings()
        except Exception as e:
            logger.error(f"Error loading settings: {e}")
            logger.warning("Using default settings")
            return Settings()
    
    def save_settings(self, settings: Settings) -> None:
        """
        Save settings to configuration file.
        
        Args:
            settings: Settings object to save
            
        Raises:
            SettingsValidationError: If settings are invalid
        """
        # Validate before saving
        self._validate_settings(settings)
        
        # Encrypt passwords and sensitive fields
        encrypted_password = self._encrypt_password(settings.pfsense_password) if settings.pfsense_password else ""
        encrypted_ssh_password = self._encrypt_password(settings.ssh_password) if settings.ssh_password else ""
        encrypted_ssh_private_key = self._encrypt_password(settings.ssh_private_key) if settings.ssh_private_key else ""
        
        # Create nested structure for JSON
        data = {
            'pfsense': {
                'host': settings.pfsense_host,
                'username': settings.pfsense_username,
                'password_encrypted': encrypted_password
            },
            'monitoring': {
                'enforcement_enabled': settings.enforcement_enabled,
                'scan_frequency_seconds': settings.scan_frequency_seconds,
                'enforcement_frequency_seconds': settings.enforcement_frequency_seconds
            },
            'web_interface': {
                'port': settings.web_interface_port,
                'username': settings.web_interface_username,
                'password_hash': settings.web_interface_password
            },
            'enforcement': {
                'method': settings.enforcement_method,
                'ssh_username': settings.ssh_username,
                'ssh_password_encrypted': encrypted_ssh_password,
                'ssh_port': settings.ssh_port,
                'api_warning_acknowledged': settings.api_warning_acknowledged,
                'ssh_auth_method': settings.ssh_auth_method,
                'ssh_private_key_encrypted': encrypted_ssh_private_key,
                'ssh_sudo_enabled': settings.ssh_sudo_enabled,
                'ssh_keep_alive': settings.ssh_keep_alive,
                'ssh_legacy_reload': settings.ssh_legacy_reload
            },
            'syslog': {
                'enabled': settings.syslog_enabled,
                'host': settings.syslog_host,
                'port': settings.syslog_port,
                'level': settings.syslog_level
            },
            'sound': {
                'enabled': settings.sound_enabled,
                'central_baseline_alerts_enabled': settings.central_baseline_sound_enabled
            },
            'config_monitoring': {
                'enabled': settings.config_monitoring_enabled
            },
            'session_monitor': {
                'enabled': settings.session_monitor_enabled,
                'frequency': settings.session_monitor_frequency,
                'exclude_ip': settings.session_monitor_exclude_ip,
                'sound_enabled': settings.session_monitor_sound,
                'notifications_enabled': settings.session_monitor_notifications,
                'enforce_ssh': settings.session_enforce_ssh,
                'enforce_web': settings.session_enforce_web,
                'full_lockdown': settings.session_full_lockdown,
                'trusted_ips': settings.trusted_ips
            },
            'baseline_id': settings.baseline_id,
            'concurrency': {
                'max_workers': settings.max_workers,
                'max_queue_size': settings.max_queue_size,
                'task_timeout': settings.task_timeout,
                'max_task_history': settings.max_task_history
            },
            'health_check': {
                'interval': settings.health_check_interval,
                'ssh_cooldown': settings.health_check_ssh_cooldown
            }
        }
        
        # Write to file with exclusive lock.
        # Open in 'a+' so the file is created if missing but NOT truncated
        # before the lock is acquired (opening with 'w' truncates immediately,
        # which races with other writers).
        with open(self.config_file, 'a+') as f:
            if sys.platform == 'win32':
                msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
            else:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                f.seek(0)
                f.truncate()
                json.dump(data, f, indent=2)
                f.flush()
            finally:
                if sys.platform == 'win32':
                    msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        
        # Secure the config file
        self.config_file.chmod(0o600)
        
        logger.info("Successfully saved settings")
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get a specific setting value.
        
        Args:
            key: Setting key (dot notation supported, e.g., 'pfsense.host')
            default: Default value if key not found
            
        Returns:
            Setting value or default
        """
        settings = self.load_settings()
        settings_dict = settings.to_dict()
        
        # Handle dot notation
        if '.' in key:
            parts = key.split('.')
            value = settings_dict
            for part in parts:
                if isinstance(value, dict) and part in value:
                    value = value[part]
                else:
                    return default
            return value
        
        return settings_dict.get(key, default)
    
    def set(self, key: str, value: Any) -> None:
        """
        Set a specific setting value.
        
        Args:
            key: Setting key
            value: Value to set
            
        Raises:
            SettingsValidationError: If value is invalid
        """
        settings = self.load_settings()
        settings_dict = settings.to_dict()
        
        # Update the value
        if key in settings_dict:
            settings_dict[key] = value
        else:
            raise SettingsValidationError(f"Unknown setting key: {key}")
        
        # Create new Settings object and save
        updated_settings = Settings.from_dict(settings_dict)
        self.save_settings(updated_settings)
    
    def _validate_settings(self, settings: Settings) -> None:
        """
        Validate settings values.
        
        Args:
            settings: Settings to validate
            
        Raises:
            SettingsValidationError: If validation fails
        """
        # Validate scan frequency
        if settings.scan_frequency_seconds < self.MIN_SCAN_FREQUENCY:
            raise SettingsValidationError(
                f"Scan frequency must be at least {self.MIN_SCAN_FREQUENCY} seconds. "
                f"Got: {settings.scan_frequency_seconds} seconds."
            )
        
        # Validate enforcement frequency
        if settings.enforcement_frequency_seconds < self.MIN_SCAN_FREQUENCY:
            raise SettingsValidationError(
                f"Enforcement frequency must be at least {self.MIN_SCAN_FREQUENCY} seconds. "
                f"Got: {settings.enforcement_frequency_seconds} seconds."
            )
        
        # Validate port numbers
        if not (1 <= settings.web_interface_port <= 65535):
            raise SettingsValidationError(
                f"Web interface port must be between 1 and 65535. "
                f"Got: {settings.web_interface_port}"
            )
        
        # Validate concurrency settings
        if not (1 <= settings.max_workers <= 32):
            raise SettingsValidationError(
                f"max_workers must be between 1 and 32. "
                f"Got: {settings.max_workers}"
            )
        
        if not (10 <= settings.max_queue_size <= 1000):
            raise SettingsValidationError(
                f"max_queue_size must be between 10 and 1000. "
                f"Got: {settings.max_queue_size}"
            )
        
        if not (30 <= settings.task_timeout <= 3600):
            raise SettingsValidationError(
                f"task_timeout must be between 30 and 3600. "
                f"Got: {settings.task_timeout}"
            )
        
        if not (100 <= settings.max_task_history <= 10000):
            raise SettingsValidationError(
                f"max_task_history must be between 100 and 10000. "
                f"Got: {settings.max_task_history}"
            )
        
        # Validate health check settings
        if not (10 <= settings.health_check_interval <= 600):
            raise SettingsValidationError(
                f"health_check_interval must be between 10 and 600. "
                f"Got: {settings.health_check_interval}"
            )
        
        if not (10 <= settings.health_check_ssh_cooldown <= 600):
            raise SettingsValidationError(
                f"health_check_ssh_cooldown must be between 10 and 600. "
                f"Got: {settings.health_check_ssh_cooldown}"
            )
    
    def _encrypt_password(self, password: str) -> str:
        """
        Encrypt a password.
        
        Args:
            password: Plain text password
            
        Returns:
            Base64-encoded encrypted password
        """
        if not password:
            return ""
        encrypted = self.cipher.encrypt(password.encode())
        return base64.b64encode(encrypted).decode()
    
    def _decrypt_password(self, encrypted_password: str) -> str:
        """
        Decrypt a password.
        
        Args:
            encrypted_password: Base64-encoded encrypted password
            
        Returns:
            Plain text password
        """
        if not encrypted_password:
            return ""
        try:
            encrypted_bytes = base64.b64decode(encrypted_password.encode())
            decrypted = self.cipher.decrypt(encrypted_bytes)
            return decrypted.decode()
        except Exception as e:
            logger.error(f"Failed to decrypt password: {e}")
            return ""
