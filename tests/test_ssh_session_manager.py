"""Property-based tests for the SSHSessionManager module.

Tests correctness properties from the SSH Web Terminal design document.
"""

from unittest.mock import patch, MagicMock

from hypothesis import given, settings, assume
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.settings_manager import Settings
from dcm_pfsense_apt_manager.core.firewall_registry import FirewallProfile


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

st_host = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789.-"),
    min_size=3,
    max_size=30,
).filter(lambda h: not h.startswith(".") and not h.endswith(".") and ".." not in h)

st_username = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789_"),
    min_size=1,
    max_size=20,
)

st_password = st.text(min_size=1, max_size=40)

st_private_key = st.text(min_size=10, max_size=200)

st_port = st.integers(min_value=1, max_value=65535)

st_auth_method = st.sampled_from(["password", "key"])

st_fw_id = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
    min_size=4,
    max_size=8,
)

st_user_id = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
    min_size=1,
    max_size=12,
)


# ---------------------------------------------------------------------------
# Property 6: Session creation uses correct credentials from Settings
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 6: Session creation uses correct credentials from Settings
@given(
    fw_id=st_fw_id,
    user_id=st_user_id,
    host=st_host,
    username=st_username,
    password=st_password,
    private_key=st_private_key,
    port=st_port,
    auth_method=st_auth_method,
    keep_alive=st.booleans(),
)
@settings(max_examples=100, deadline=None)
def test_session_creation_uses_correct_credentials(
    fw_id, user_id, host, username, password, private_key, port, auth_method, keep_alive
):
    """For any new session creation request, the SSHSessionManager SHALL read
    credentials from SettingsManager and construct a PFSenseSSHClient with the
    matching host, username, password (or private_key), port, and auth_method
    from the firewall's Settings.

    **Validates: Requirements 5.3, 7.1**
    """
    # Build a Settings object with the generated credentials
    generated_settings = Settings(
        pfsense_host=host,
        ssh_username=username,
        ssh_password=password,
        ssh_private_key=private_key,
        ssh_port=port,
        ssh_auth_method=auth_method,
        ssh_keep_alive=keep_alive,
    )

    # Mock FirewallRegistry
    mock_registry = MagicMock()
    mock_registry.get_firewall.return_value = FirewallProfile(
        id=fw_id,
        name=f"fw-{fw_id}",
        host=host,
        added_at="2024-01-01T00:00:00",
    )
    mock_registry.get_config_file.return_value = f"/fake/path/{fw_id}/config.json"

    # Mock SettingsManager to return our generated settings
    mock_settings_mgr = MagicMock()
    mock_settings_mgr.load_settings.return_value = generated_settings

    # Mock PFSenseSSHClient to capture constructor args and avoid real SSH
    mock_ssh_client_instance = MagicMock()
    mock_ssh_client_instance.client = MagicMock()
    mock_transport = MagicMock()
    mock_channel = MagicMock()
    mock_transport.open_session.return_value = mock_channel
    mock_ssh_client_instance.client.get_transport.return_value = mock_transport

    captured_kwargs = {}

    def capture_ssh_client(**kwargs):
        captured_kwargs.update(kwargs)
        return mock_ssh_client_instance

    with patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.SettingsManager",
        return_value=mock_settings_mgr,
    ), patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.PFSenseSSHClient",
        side_effect=capture_ssh_client,
    ):
        from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager

        manager = SSHSessionManager(registry=mock_registry)
        session = manager.create_session(fw_id=fw_id, user_id=user_id)

    # Verify PFSenseSSHClient was constructed with the correct credentials
    assert captured_kwargs["host"] == host, (
        f"Expected host={host!r}, got {captured_kwargs.get('host')!r}"
    )
    assert captured_kwargs["username"] == username, (
        f"Expected username={username!r}, got {captured_kwargs.get('username')!r}"
    )
    assert captured_kwargs["port"] == port, (
        f"Expected port={port}, got {captured_kwargs.get('port')}"
    )
    assert captured_kwargs["auth_method"] == auth_method, (
        f"Expected auth_method={auth_method!r}, got {captured_kwargs.get('auth_method')!r}"
    )

    # Verify password/key based on auth_method
    if auth_method == "password":
        assert captured_kwargs["password"] == password, (
            f"Expected password={password!r}, got {captured_kwargs.get('password')!r}"
        )
        assert captured_kwargs.get("private_key") is None, (
            "private_key should be None for password auth"
        )
    else:
        assert captured_kwargs["private_key"] == private_key, (
            f"Expected private_key={private_key!r}, got {captured_kwargs.get('private_key')!r}"
        )
        assert captured_kwargs.get("password") is None, (
            "password should be None for key auth"
        )

    # Verify the session was created with correct metadata
    assert session.fw_id == fw_id
    assert session.user_id == user_id
    assert session.keep_alive == keep_alive

    # Verify connect() was called on the SSH client
    mock_ssh_client_instance.connect.assert_called_once()


# ---------------------------------------------------------------------------
# Property 9: Disconnect behavior respects keep_alive setting
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 9: Disconnect behavior respects keep_alive setting
@given(
    fw_id=st_fw_id,
    user_id=st_user_id,
    host=st_host,
    username=st_username,
    password=st_password,
    private_key=st_private_key,
    port=st_port,
    auth_method=st_auth_method,
    keep_alive=st.booleans(),
    ws_sid=st.text(
        alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
        min_size=4,
        max_size=12,
    ),
)
@settings(max_examples=100, deadline=None)
def test_disconnect_behavior_respects_keep_alive(
    fw_id, user_id, host, username, password, private_key, port, auth_method, keep_alive, ws_sid
):
    """For any active SSH terminal session, when the WebSocket disconnects:
    if keep_alive is False, the SSH session SHALL be destroyed;
    if keep_alive is True, the SSH session SHALL remain alive and available
    for future reattachment.

    **Validates: Requirements 7.2, 7.3**
    """
    # Build a Settings object with the generated credentials
    generated_settings = Settings(
        pfsense_host=host,
        ssh_username=username,
        ssh_password=password,
        ssh_private_key=private_key,
        ssh_port=port,
        ssh_auth_method=auth_method,
        ssh_keep_alive=keep_alive,
    )

    # Mock FirewallRegistry
    mock_registry = MagicMock()
    mock_registry.get_firewall.return_value = FirewallProfile(
        id=fw_id,
        name=f"fw-{fw_id}",
        host=host,
        added_at="2024-01-01T00:00:00",
    )
    mock_registry.get_config_file.return_value = f"/fake/path/{fw_id}/config.json"

    # Mock SettingsManager to return our generated settings
    mock_settings_mgr = MagicMock()
    mock_settings_mgr.load_settings.return_value = generated_settings

    # Mock PFSenseSSHClient to avoid real SSH connections
    mock_ssh_client_instance = MagicMock()
    mock_ssh_client_instance.client = MagicMock()
    mock_transport = MagicMock()
    mock_channel = MagicMock()
    mock_channel.closed = False
    mock_transport.open_session.return_value = mock_channel
    mock_ssh_client_instance.client.get_transport.return_value = mock_transport

    with patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.SettingsManager",
        return_value=mock_settings_mgr,
    ), patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.PFSenseSSHClient",
        return_value=mock_ssh_client_instance,
    ):
        from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager

        manager = SSHSessionManager(registry=mock_registry)

        # 1. Create a session
        session = manager.create_session(fw_id=fw_id, user_id=user_id)
        session_id = session.session_id

        # 2. Attach a WebSocket
        attached = manager.attach_websocket(session_id, ws_sid)
        assert attached, "WebSocket should attach successfully"
        assert manager.get_session(session_id).ws_sid == ws_sid

        # 3. Detach the WebSocket (simulates disconnect)
        manager.detach_websocket(session_id)

        # 4. Verify behavior based on keep_alive
        if keep_alive:
            # Session SHALL remain alive and available for reattachment
            persisted = manager.get_session(session_id)
            assert persisted is not None, (
                "Session should persist after detach when keep_alive=True"
            )
            assert persisted.ws_sid is None, (
                "ws_sid should be None after detach"
            )
            assert persisted.keep_alive is True, (
                "keep_alive flag should remain True"
            )
            # SSH client should NOT have been disconnected
            mock_ssh_client_instance.disconnect.assert_not_called()
            # Channel should NOT have been closed
            mock_channel.close.assert_not_called()

            # Clean up for next iteration
            manager.destroy_session(session_id)
        else:
            # Session SHALL be destroyed
            assert manager.get_session(session_id) is None, (
                "Session should be destroyed after detach when keep_alive=False"
            )
            # SSH client should have been disconnected
            mock_ssh_client_instance.disconnect.assert_called_once()


# ---------------------------------------------------------------------------
# Property 4: Session reattachment preserves SSH connection
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 4: Session reattachment preserves SSH connection
@given(
    fw_id=st_fw_id,
    user_id=st_user_id,
    host=st_host,
    username=st_username,
    password=st_password,
    private_key=st_private_key,
    port=st_port,
    auth_method=st_auth_method,
    ws_sid_1=st.text(
        alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
        min_size=4,
        max_size=12,
    ),
    ws_sid_2=st.text(
        alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
        min_size=4,
        max_size=12,
    ),
)
@settings(max_examples=100, deadline=None)
def test_session_reattachment_preserves_ssh_connection(
    fw_id, user_id, host, username, password, private_key, port, auth_method,
    ws_sid_1, ws_sid_2,
):
    """For any active SSH terminal session, detaching the WebSocket (simulating
    pop-out) and reattaching a new WebSocket with the same session_id SHALL
    succeed, and the underlying SSH channel SHALL remain connected without
    interruption.

    **Validates: Requirements 3.7, 4.4, 5.4, 7.7**
    """
    # Session reattachment only applies to keep_alive sessions (pop-out / reuse)
    generated_settings = Settings(
        pfsense_host=host,
        ssh_username=username,
        ssh_password=password,
        ssh_private_key=private_key,
        ssh_port=port,
        ssh_auth_method=auth_method,
        ssh_keep_alive=True,  # must be True for reattachment to work
    )

    # Mock FirewallRegistry
    mock_registry = MagicMock()
    mock_registry.get_firewall.return_value = FirewallProfile(
        id=fw_id,
        name=f"fw-{fw_id}",
        host=host,
        added_at="2024-01-01T00:00:00",
    )
    mock_registry.get_config_file.return_value = f"/fake/path/{fw_id}/config.json"

    # Mock SettingsManager
    mock_settings_mgr = MagicMock()
    mock_settings_mgr.load_settings.return_value = generated_settings

    # Mock PFSenseSSHClient — track channel state to verify no interruption
    mock_ssh_client_instance = MagicMock()
    mock_ssh_client_instance.client = MagicMock()
    mock_transport = MagicMock()
    mock_channel = MagicMock()
    mock_channel.closed = False
    mock_transport.open_session.return_value = mock_channel
    mock_ssh_client_instance.client.get_transport.return_value = mock_transport

    with patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.SettingsManager",
        return_value=mock_settings_mgr,
    ), patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.PFSenseSSHClient",
        return_value=mock_ssh_client_instance,
    ):
        from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager

        manager = SSHSessionManager(registry=mock_registry)

        # 1. Create a keep-alive session
        session = manager.create_session(fw_id=fw_id, user_id=user_id)
        session_id = session.session_id
        original_channel = session.channel
        original_ssh_client = session.ssh_client

        # 2. Attach the first WebSocket (simulates initial Terminal_Panel)
        attached_1 = manager.attach_websocket(session_id, ws_sid_1)
        assert attached_1, "First WebSocket attach should succeed"
        assert manager.get_session(session_id).ws_sid == ws_sid_1

        # 3. Detach the first WebSocket (simulates pop-out / tab close)
        manager.detach_websocket(session_id)

        # Session must survive detach because keep_alive=True
        persisted = manager.get_session(session_id)
        assert persisted is not None, (
            "Session should persist after detach when keep_alive=True"
        )
        assert persisted.ws_sid is None, (
            "ws_sid should be None after detach"
        )

        # SSH channel must NOT have been closed or disconnected
        mock_channel.close.assert_not_called()
        mock_ssh_client_instance.disconnect.assert_not_called()

        # 4. Reattach a new WebSocket (simulates Terminal_Page reconnect)
        attached_2 = manager.attach_websocket(session_id, ws_sid_2)
        assert attached_2, "Second WebSocket reattach should succeed"

        reattached = manager.get_session(session_id)
        assert reattached is not None, "Session should still exist after reattach"
        assert reattached.ws_sid == ws_sid_2, (
            f"ws_sid should be updated to new WebSocket sid, "
            f"got {reattached.ws_sid!r} instead of {ws_sid_2!r}"
        )

        # 5. Verify the SSH connection is the SAME — no interruption
        assert reattached.channel is original_channel, (
            "SSH channel must be the same object after reattachment"
        )
        assert reattached.ssh_client is original_ssh_client, (
            "SSH client must be the same object after reattachment"
        )
        assert reattached.session_id == session_id, (
            "Session ID must remain unchanged after reattachment"
        )

        # SSH resources must still not have been touched
        mock_channel.close.assert_not_called()
        mock_ssh_client_instance.disconnect.assert_not_called()

        # 6. Verify the session is still functional — write should work
        test_data = b"echo hello\n"
        manager.write(session_id, test_data)
        mock_channel.sendall.assert_called_with(test_data)

        # Clean up
        manager.destroy_session(session_id)


# ---------------------------------------------------------------------------
# Property 5: Session creation fallback when no persistent session exists
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 5: Session creation fallback when no persistent session exists
@given(
    fw_id=st_fw_id,
    user_id=st_user_id,
    host=st_host,
    username=st_username,
    password=st_password,
    private_key=st_private_key,
    port=st_port,
    auth_method=st_auth_method,
    keep_alive=st.booleans(),
)
@settings(max_examples=100, deadline=None)
def test_session_creation_fallback_when_no_persistent_session(
    fw_id, user_id, host, username, password, private_key, port, auth_method, keep_alive
):
    """For any firewall where ssh_keep_alive is enabled but no persistent session
    exists, requesting session_mode=existing SHALL create a new session and return
    an informational message. For any firewall where ssh_keep_alive is disabled,
    requesting session_mode=existing SHALL also create a new session.

    This test verifies the manager-level behavior that supports the fallback
    pattern: get_persistent_session returns None when no session exists, and
    create_session can be called as a fallback to produce a valid session.

    **Validates: Requirements 4.5, 4.6, 13.6**
    """
    generated_settings = Settings(
        pfsense_host=host,
        ssh_username=username,
        ssh_password=password,
        ssh_private_key=private_key,
        ssh_port=port,
        ssh_auth_method=auth_method,
        ssh_keep_alive=keep_alive,
    )

    # Mock FirewallRegistry
    mock_registry = MagicMock()
    mock_registry.get_firewall.return_value = FirewallProfile(
        id=fw_id,
        name=f"fw-{fw_id}",
        host=host,
        added_at="2024-01-01T00:00:00",
    )
    mock_registry.get_config_file.return_value = f"/fake/path/{fw_id}/config.json"

    # Mock SettingsManager
    mock_settings_mgr = MagicMock()
    mock_settings_mgr.load_settings.return_value = generated_settings

    # Mock PFSenseSSHClient
    mock_ssh_client_instance = MagicMock()
    mock_ssh_client_instance.client = MagicMock()
    mock_transport = MagicMock()
    mock_channel = MagicMock()
    mock_channel.closed = False
    mock_transport.open_session.return_value = mock_channel
    mock_ssh_client_instance.client.get_transport.return_value = mock_transport

    with patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.SettingsManager",
        return_value=mock_settings_mgr,
    ), patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.PFSenseSSHClient",
        return_value=mock_ssh_client_instance,
    ):
        from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager

        manager = SSHSessionManager(registry=mock_registry)

        # --- Simulate session_mode=existing fallback pattern ---

        # Step 1: No persistent session exists on a fresh manager
        persistent = manager.get_persistent_session(fw_id)
        assert persistent is None, (
            "get_persistent_session should return None when no sessions exist"
        )

        # Step 2: Since no persistent session exists, fall back to creating
        # a new session (this is what the TerminalNamespace does on
        # session_mode=existing when get_persistent_session returns None)
        session = manager.create_session(fw_id=fw_id, user_id=user_id)

        # Step 3: Verify the fallback session was created successfully
        assert session is not None, "Fallback session creation should succeed"
        assert session.fw_id == fw_id, (
            f"Session fw_id should be {fw_id!r}, got {session.fw_id!r}"
        )
        assert session.user_id == user_id, (
            f"Session user_id should be {user_id!r}, got {session.user_id!r}"
        )
        assert session.channel is mock_channel, (
            "Session should have an active SSH channel"
        )
        assert session.session_id is not None and len(session.session_id) > 0, (
            "Session should have a valid session_id"
        )

        # Step 4: The session should be retrievable from the manager
        retrieved = manager.get_session(session.session_id)
        assert retrieved is session, (
            "Created fallback session should be tracked by the manager"
        )

        # Step 5: Verify keep_alive flag matches settings — the fallback
        # session inherits keep_alive from the firewall's settings
        assert session.keep_alive == keep_alive, (
            f"Session keep_alive should match settings ({keep_alive}), "
            f"got {session.keep_alive}"
        )

        # Step 6: If keep_alive is True, the new session should now be
        # discoverable as the persistent session for this firewall
        if keep_alive:
            persistent_after = manager.get_persistent_session(fw_id)
            assert persistent_after is not None, (
                "After fallback creation with keep_alive=True, "
                "get_persistent_session should return the new session"
            )
            assert persistent_after.session_id == session.session_id, (
                "Persistent session should be the one we just created"
            )
        else:
            # With keep_alive=False, there's still no persistent session
            persistent_after = manager.get_persistent_session(fw_id)
            assert persistent_after is None, (
                "With keep_alive=False, get_persistent_session should "
                "still return None even after session creation"
            )

        # Step 7: Verify SSH connection was established (connect called)
        mock_ssh_client_instance.connect.assert_called_once()

        # Clean up
        manager.destroy_session(session.session_id)


# ---------------------------------------------------------------------------
# Property 11: One persistent session per firewall
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 11: One persistent session per firewall
@given(
    fw_id=st_fw_id,
    user_ids=st.lists(
        st_user_id,
        min_size=2,
        max_size=5,
    ),
    host=st_host,
    username=st_username,
    password=st_password,
    private_key=st_private_key,
    port=st_port,
    auth_method=st_auth_method,
)
@settings(max_examples=100, deadline=None)
def test_one_persistent_session_per_firewall(
    fw_id, user_ids, host, username, password, private_key, port, auth_method,
):
    """For any firewall with ssh_keep_alive enabled, the SSHSessionManager
    SHALL maintain at most one persistent session. Creating a new keep-alive
    session for a firewall that already has one SHALL reuse or replace the
    existing persistent session.

    **Validates: Requirements 7.6**
    """
    generated_settings = Settings(
        pfsense_host=host,
        ssh_username=username,
        ssh_password=password,
        ssh_private_key=private_key,
        ssh_port=port,
        ssh_auth_method=auth_method,
        ssh_keep_alive=True,  # keep_alive must be True for persistent sessions
    )

    # Mock FirewallRegistry
    mock_registry = MagicMock()
    mock_registry.get_firewall.return_value = FirewallProfile(
        id=fw_id,
        name=f"fw-{fw_id}",
        host=host,
        added_at="2024-01-01T00:00:00",
    )
    mock_registry.get_config_file.return_value = f"/fake/path/{fw_id}/config.json"

    # Mock SettingsManager
    mock_settings_mgr = MagicMock()
    mock_settings_mgr.load_settings.return_value = generated_settings

    # Mock PFSenseSSHClient — return a fresh mock per call so each session
    # gets its own client/channel objects
    def make_ssh_client(**kwargs):
        client = MagicMock()
        client.client = MagicMock()
        transport = MagicMock()
        channel = MagicMock()
        channel.closed = False
        transport.open_session.return_value = channel
        client.client.get_transport.return_value = transport
        return client

    with patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.SettingsManager",
        return_value=mock_settings_mgr,
    ), patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.PFSenseSSHClient",
        side_effect=make_ssh_client,
    ):
        from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager

        manager = SSHSessionManager(registry=mock_registry)

        created_session_ids = []

        # Create multiple keep-alive sessions for the SAME firewall
        for uid in user_ids:
            session = manager.create_session(fw_id=fw_id, user_id=uid)
            created_session_ids.append(session.session_id)

            # After each creation, at most one persistent session must exist
            persistent = manager.get_persistent_session(fw_id)
            assert persistent is not None, (
                "There should be exactly one persistent session after creation"
            )
            assert persistent.session_id == session.session_id, (
                "The persistent session should be the most recently created one"
            )

            # Count all keep_alive sessions for this firewall
            persistent_count = sum(
                1 for s in manager._sessions.values()
                if s.fw_id == fw_id and s.keep_alive
            )
            assert persistent_count <= 1, (
                f"Expected at most 1 persistent session for firewall {fw_id}, "
                f"found {persistent_count}"
            )

        # After all creations, only the last session should survive as persistent
        final_persistent = manager.get_persistent_session(fw_id)
        assert final_persistent is not None, (
            "A persistent session should exist after all creations"
        )
        assert final_persistent.session_id == created_session_ids[-1], (
            "The surviving persistent session should be the last one created"
        )

        # All previous sessions should have been destroyed (replaced)
        for old_id in created_session_ids[:-1]:
            assert manager.get_session(old_id) is None, (
                f"Old session {old_id} should have been destroyed when replaced"
            )

        # Clean up
        manager.destroy_session(final_persistent.session_id)


# ---------------------------------------------------------------------------
# Property 10: SSH connection error propagation
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 10: SSH connection error propagation
@given(
    fw_id=st_fw_id,
    user_id=st_user_id,
    host=st_host,
    username=st_username,
    password=st_password,
    private_key=st_private_key,
    port=st_port,
    auth_method=st_auth_method,
    keep_alive=st.booleans(),
    error_message=st.text(min_size=1, max_size=80).filter(lambda s: s.strip()),
)
@settings(max_examples=100, deadline=None)
def test_ssh_connection_error_propagation(
    fw_id, user_id, host, username, password, private_key, port, auth_method,
    keep_alive, error_message,
):
    """For any SSH connection failure (e.g., SSHConnectionError, authentication
    failure, timeout), the SSHSessionManager SHALL return an error to the caller
    containing a failure reason message, and no session SHALL be created.

    **Validates: Requirements 7.4**
    """
    from dcm_pfsense_apt_manager.core.ssh_client import SSHConnectionError

    generated_settings = Settings(
        pfsense_host=host,
        ssh_username=username,
        ssh_password=password,
        ssh_private_key=private_key,
        ssh_port=port,
        ssh_auth_method=auth_method,
        ssh_keep_alive=keep_alive,
    )

    # Mock FirewallRegistry
    mock_registry = MagicMock()
    mock_registry.get_firewall.return_value = FirewallProfile(
        id=fw_id,
        name=f"fw-{fw_id}",
        host=host,
        added_at="2024-01-01T00:00:00",
    )
    mock_registry.get_config_file.return_value = f"/fake/path/{fw_id}/config.json"

    # Mock SettingsManager
    mock_settings_mgr = MagicMock()
    mock_settings_mgr.load_settings.return_value = generated_settings

    # Mock PFSenseSSHClient — connect() raises SSHConnectionError
    mock_ssh_client_instance = MagicMock()
    mock_ssh_client_instance.connect.side_effect = SSHConnectionError(error_message)

    with patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.SettingsManager",
        return_value=mock_settings_mgr,
    ), patch(
        "dcm_pfsense_apt_manager.core.ssh_session_manager.PFSenseSSHClient",
        return_value=mock_ssh_client_instance,
    ):
        from dcm_pfsense_apt_manager.core.ssh_session_manager import SSHSessionManager

        manager = SSHSessionManager(registry=mock_registry)

        # Attempt to create a session — should raise SSHConnectionError
        raised = False
        try:
            manager.create_session(fw_id=fw_id, user_id=user_id)
        except SSHConnectionError as exc:
            raised = True
            # The error message should propagate to the caller
            assert str(exc) == error_message, (
                f"Expected error message {error_message!r}, got {str(exc)!r}"
            )

        assert raised, (
            "SSHConnectionError should be raised when SSH connection fails"
        )

        # No session should have been created
        assert len(manager._sessions) == 0, (
            f"Expected 0 sessions after connection failure, "
            f"found {len(manager._sessions)}"
        )

        # get_persistent_session should also return None
        assert manager.get_persistent_session(fw_id) is None, (
            "No persistent session should exist after connection failure"
        )
