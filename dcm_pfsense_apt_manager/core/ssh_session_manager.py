"""
SSH Session Manager for DCM Pfsense APT Manager.

Manages interactive SSH terminal sessions for the web-based SSH terminal.
Handles session lifecycle, keep-alive persistence, WebSocket binding,
and cleanup of stale sessions.
"""

import uuid
import threading
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Dict

import paramiko

from dcm_pfsense_apt_manager.core.ssh_client import PFSenseSSHClient, SSHConnectionError
from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager
from dcm_pfsense_apt_manager.core.firewall_registry import FirewallRegistry

logger = logging.getLogger(__name__)


@dataclass
class SSHTerminalSession:
    """Represents one interactive SSH shell session."""
    session_id: str
    fw_id: str
    user_id: str
    ssh_client: PFSenseSSHClient
    channel: paramiko.Channel
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_activity: datetime = field(default_factory=datetime.utcnow)
    keep_alive: bool = False
    ws_sid: Optional[str] = None
    reader_running: bool = False


class SSHSessionManager:
    """
    Manages SSH terminal sessions across all firewalls.

    Thread-safe singleton that tracks active interactive SSH sessions,
    handles keep-alive persistence, WebSocket binding/unbinding,
    and stale session cleanup.
    """

    def __init__(self, registry: FirewallRegistry):
        """
        Initialize the SSH Session Manager.

        Args:
            registry: FirewallRegistry for looking up firewall profiles
                      and resolving config file paths.
        """
        self._registry = registry
        self._sessions: Dict[str, SSHTerminalSession] = {}
        self._lock = threading.Lock()

    def create_session(self, fw_id: str, user_id: str, force_keep_alive: bool = None) -> SSHTerminalSession:
        """
        Create a new SSH session using credentials from SettingsManager.

        Retrieves the firewall's SSH credentials from the encrypted settings
        store, creates a PFSenseSSHClient, connects, and opens an interactive
        shell channel.

        When keep_alive is True (either from settings or force_keep_alive),
        enforces one persistent session per firewall — any existing persistent
        session for the same firewall is destroyed before creating the new one.

        Args:
            fw_id: Firewall ID from the registry.
            user_id: Authenticated user ID.
            force_keep_alive: If not None, overrides the ssh_keep_alive setting.
                              Use False to create a non-persistent session even
                              when ssh_keep_alive is enabled in settings.

        Returns:
            SSHTerminalSession with an active interactive shell channel.

        Raises:
            SSHConnectionError: If SSH connection or channel open fails.
            ValueError: If the firewall is not found in the registry.
        """
        firewall = self._registry.get_firewall(fw_id)
        if firewall is None:
            raise ValueError(f"Firewall not found: {fw_id}")

        # Load settings for this firewall
        config_file = str(self._registry.get_config_file(fw_id))
        try:
            settings_mgr = SettingsManager(config_file)
            settings = settings_mgr.load_settings()
        except Exception:
            logger.exception("Failed to retrieve SSH credentials for firewall %s", fw_id)
            raise SSHConnectionError("Failed to retrieve SSH credentials")

        # Build SSH client from settings.
        # Fall back to pfSense web credentials when dedicated SSH credentials
        # are not configured — pfSense typically uses the same admin account
        # for both the web GUI and SSH.
        ssh_host = settings.pfsense_host or firewall.host
        ssh_user = settings.ssh_username or settings.pfsense_username
        if settings.ssh_auth_method == "key" and settings.ssh_private_key:
            ssh_pass = None
            ssh_key = settings.ssh_private_key
        else:
            ssh_pass = settings.ssh_password or settings.pfsense_password
            ssh_key = None

        ssh_client = PFSenseSSHClient(
            host=ssh_host,
            username=ssh_user,
            password=ssh_pass,
            port=settings.ssh_port,
            auth_method=settings.ssh_auth_method,
            private_key=ssh_key,
        )

        try:
            ssh_client.connect()
        except SSHConnectionError:
            raise
        except Exception as e:
            raise SSHConnectionError(f"SSH connection failed: {e}")

        # Open interactive shell channel
        try:
            transport = ssh_client.client.get_transport()
            channel = transport.open_session()
            channel.get_pty(term="xterm-256color", width=80, height=24)
            channel.invoke_shell()
        except Exception as e:
            ssh_client.disconnect()
            raise SSHConnectionError(f"Failed to open interactive shell: {e}")

        session_id = str(uuid.uuid4())
        keep_alive = force_keep_alive if force_keep_alive is not None else settings.ssh_keep_alive

        session = SSHTerminalSession(
            session_id=session_id,
            fw_id=fw_id,
            user_id=user_id,
            ssh_client=ssh_client,
            channel=channel,
            keep_alive=keep_alive,
        )

        with self._lock:
            # Enforce one persistent session per firewall
            if keep_alive:
                existing = self._find_persistent_session(fw_id)
                if existing is not None:
                    self._destroy_session_unlocked(existing.session_id)

            self._sessions[session_id] = session

        logger.info(
            "SSH session OPENED: session=%s firewall=%s user=%s keep_alive=%s host=%s",
            session_id, fw_id, user_id, keep_alive, ssh_host,
        )
        return session

    def get_persistent_session(self, fw_id: str) -> Optional[SSHTerminalSession]:
        """
        Return the keep-alive session for a firewall, if any.

        Args:
            fw_id: Firewall ID.

        Returns:
            The persistent SSHTerminalSession, or None if none exists.
        """
        with self._lock:
            return self._find_persistent_session(fw_id)

    def ensure_persistent_session(self, fw_id: str, user_id: str) -> SSHTerminalSession:
        """Ensure exactly one live persistent session exists for a firewall.

        - If a persistent session exists and is alive, returns it (no duplicate).
        - If a persistent session exists but is dead, destroys it and creates a new one.
        - If no persistent session exists, creates a new one with keep_alive=True.

        This is the safe entry point that prevents duplicate persistent sessions.

        Args:
            fw_id: Firewall ID from the registry.
            user_id: Authenticated user ID.

        Returns:
            SSHTerminalSession with keep_alive=True.

        Raises:
            SSHConnectionError: If SSH connection fails.
            ValueError: If the firewall is not found.
        """
        with self._lock:
            existing = self._find_persistent_session(fw_id)
            if existing is not None:
                # Check if the existing session is still alive
                alive = False
                try:
                    transport = existing.ssh_client.client.get_transport() if existing.ssh_client and existing.ssh_client.client else None
                    if transport is not None and transport.is_active():
                        if existing.channel is not None and not existing.channel.closed:
                            alive = True
                except Exception:
                    pass

                if alive:
                    logger.info(
                        "Persistent session already alive for firewall %s: session=%s",
                        fw_id, existing.session_id,
                    )
                    return existing
                else:
                    # Dead persistent session — destroy it
                    logger.info(
                        "Destroying dead persistent session for firewall %s: session=%s",
                        fw_id, existing.session_id,
                    )
                    self._destroy_session_unlocked(existing.session_id)

        # Create a new persistent session (force keep_alive=True regardless of settings)
        return self.create_session(fw_id, user_id, force_keep_alive=True)

    def get_persistent_session_status(self, fw_id: str) -> dict:
        """Return status information about the persistent session for a firewall.

        Returns:
            Dict with keys: exists, alive, session_id, created_at, connected.
        """
        with self._lock:
            session = self._find_persistent_session(fw_id)
            if session is None:
                return {
                    'exists': False,
                    'alive': False,
                    'session_id': None,
                    'created_at': None,
                    'connected': False,
                }

            alive = False
            try:
                transport = session.ssh_client.client.get_transport() if session.ssh_client and session.ssh_client.client else None
                if transport is not None and transport.is_active():
                    if session.channel is not None and not session.channel.closed:
                        alive = True
            except Exception:
                pass

            return {
                'exists': True,
                'alive': alive,
                'session_id': session.session_id,
                'created_at': session.created_at.isoformat(),
                'connected': session.ws_sid is not None,
            }


    def attach_websocket(self, session_id: str, ws_sid: str) -> bool:
        """
        Bind a SocketIO sid to an existing session (for reattach/pop-out).

        Args:
            session_id: The SSH session ID.
            ws_sid: The SocketIO session ID to bind.

        Returns:
            True if the session was found and bound, False otherwise.
        """
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return False
            session.ws_sid = ws_sid
            session.last_activity = datetime.utcnow()
        logger.info("Attached WebSocket %s to session %s", ws_sid, session_id)
        return True

    def detach_websocket(self, session_id: str) -> None:
        """
        Unbind the SocketIO sid from a session.

        If the session's keep_alive flag is False, the session is destroyed.

        Args:
            session_id: The SSH session ID.
        """
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return
            session.ws_sid = None
            if not session.keep_alive:
                self._destroy_session_unlocked(session_id)
                logger.info("Session %s destroyed on WebSocket detach (keep_alive=False)", session_id)
            else:
                logger.info("WebSocket detached from session %s (keep_alive=True, session persists)", session_id)

    def write(self, session_id: str, data: bytes) -> None:
        """
        Send data to the SSH channel.

        Args:
            session_id: The SSH session ID.
            data: Bytes to send to the SSH channel.

        Raises:
            ValueError: If the session is not found.
        """
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise ValueError(f"Session not found: {session_id}")
            session.last_activity = datetime.utcnow()
            channel = session.channel

        channel.sendall(data)

    def destroy_session(self, session_id: str) -> None:
        """
        Close SSH connection and remove session from tracking.

        Args:
            session_id: The SSH session ID.
        """
        with self._lock:
            self._destroy_session_unlocked(session_id)

    def get_session(self, session_id: str) -> Optional[SSHTerminalSession]:
        """
        Look up a session by ID.

        Args:
            session_id: The SSH session ID.

        Returns:
            The SSHTerminalSession, or None if not found.
        """
        with self._lock:
            return self._sessions.get(session_id)

    def cleanup_stale_sessions(self, max_idle_seconds: int = 3600) -> None:
        """
        Destroy sessions idle beyond threshold.

        Args:
            max_idle_seconds: Maximum idle time in seconds before a session
                              is considered stale. Defaults to 3600 (1 hour).
        """
        now = datetime.utcnow()
        with self._lock:
            stale_ids = [
                sid for sid, session in self._sessions.items()
                if (now - session.last_activity).total_seconds() > max_idle_seconds
            ]
            for sid in stale_ids:
                self._destroy_session_unlocked(sid)
                logger.info("Cleaned up stale session %s", sid)

    # ------------------------------------------------------------------
    # Internal helpers (must be called with self._lock held)
    # ------------------------------------------------------------------

    def _find_persistent_session(self, fw_id: str) -> Optional[SSHTerminalSession]:
        """Find the keep-alive session for a firewall (lock must be held)."""
        for session in self._sessions.values():
            if session.fw_id == fw_id and session.keep_alive:
                return session
        return None

    def _destroy_session_unlocked(self, session_id: str) -> None:
        """Close SSH resources and remove session (lock must be held)."""
        session = self._sessions.pop(session_id, None)
        if session is None:
            return
        try:
            if session.channel and not session.channel.closed:
                session.channel.close()
        except Exception:
            logger.debug("Error closing channel for session %s", session_id, exc_info=True)
        try:
            session.ssh_client.disconnect()
        except Exception:
            logger.debug("Error disconnecting SSH for session %s", session_id, exc_info=True)
        logger.info(
            "SSH session CLOSED: session=%s firewall=%s user=%s keep_alive=%s",
            session_id, session.fw_id, session.user_id, session.keep_alive,
        )

    def list_sessions(self, fw_id: str) -> list:
        """Return a list of active sessions for a firewall.

        Each entry is a dict with session_id, user_id, created_at,
        keep_alive, and connected (whether a WebSocket is attached).

        Only sessions with a live SSH transport are included — dead or
        disconnected sessions are filtered out.
        """
        with self._lock:
            result = []
            dead_ids = []
            for s in self._sessions.values():
                if s.fw_id != fw_id:
                    continue
                # Check if the SSH connection is still alive
                alive = False
                try:
                    transport = s.ssh_client.client.get_transport() if s.ssh_client and s.ssh_client.client else None
                    if transport is not None and transport.is_active():
                        if s.channel is not None and not s.channel.closed:
                            alive = True
                except Exception:
                    pass
                if not alive:
                    dead_ids.append(s.session_id)
                    continue
                result.append({
                    'session_id': s.session_id,
                    'user_id': s.user_id,
                    'created_at': s.created_at.isoformat(),
                    'keep_alive': s.keep_alive,
                    'connected': s.ws_sid is not None,
                })
            # Clean up dead sessions (but never destroy persistent ones —
            # they may reconnect)
            for sid in dead_ids:
                s = self._sessions.get(sid)
                if s and not s.keep_alive:
                    self._destroy_session_unlocked(sid)
            return result
