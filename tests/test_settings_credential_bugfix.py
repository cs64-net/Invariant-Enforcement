"""
Bug Condition Exploration Tests — Settings Credential Update Fix

**Validates: Requirements 1.1, 1.2, 1.3, 2.1, 2.2, 2.3**

These tests encode the EXPECTED (correct) behavior. They are designed to FAIL
on unfixed code, proving the bug exists. Once the fix is applied, they should PASS.

Property 1: Fault Condition — Settings Page Inaccessible With Invalid Credentials
  When PFSenseClient.__init__ raises an authentication/connection error,
  the settings page should still render with settings loaded from disk (not None),
  all configuration forms visible, and a warning flash message.

Property 2 (stale client): When credentials are updated on disk, perform_scan()
  should use the new credentials, not the stale ones cached in pfsense_client.
"""

import os
import sys
import tempfile
import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock
from datetime import datetime

import pytest
from hypothesis import given, settings as hyp_settings, assume, HealthCheck
from hypothesis import strategies as st

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

from dcm_pfsense_apt_manager.core.pfsense_client import (
    PFSenseClient,
    PFSenseAuthenticationError,
    PFSenseConnectionError,
)
from dcm_pfsense_apt_manager.core.settings_manager import SettingsManager, Settings
from dcm_pfsense_apt_manager.core.monitoring_engine import MonitoringEngine
from dcm_pfsense_apt_manager.core.config_manager import ConfigDiff

# Werkzeug 3.x uses scrypt by default which isn't available in Python 3.8.
# Patch generate_password_hash to use pbkdf2 before importing the app module.
import werkzeug.security as _ws
_orig_gen = _ws.generate_password_hash
def _compat_gen(password, method="pbkdf2:sha256", salt_length=16):
    return _orig_gen(password, method=method, salt_length=salt_length)
_ws.generate_password_hash = _compat_gen

# Now safe to import the app module
import dcm_pfsense_apt_manager.web.app as app_mod


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

credential_text = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N")),
    min_size=1,
    max_size=20,
).filter(lambda s: s.strip() != "")

host_text = st.just("https://firewall.local")

pfsense_errors = st.sampled_from([
    PFSenseAuthenticationError("Login failed for user 'admin'. Please check your credentials."),
    PFSenseConnectionError("Error during login: Connection refused"),
    PFSenseConnectionError("Network error: Unable to reach PFSense firewall"),
])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_temp_config(tmp_dir, host, username, password):
    """Create a minimal valid config.json and return its path."""
    config_path = Path(tmp_dir) / "config.json"
    baselines_dir = Path(tmp_dir) / "baselines"
    baselines_dir.mkdir(parents=True, exist_ok=True)

    sm = SettingsManager(str(config_path))
    s = Settings(
        pfsense_host=host,
        pfsense_username=username,
        pfsense_password=password,
    )
    sm.save_settings(s)
    return str(config_path)


def _setup_app(tmp_dir, config_path):
    """Patch app module globals to use temp directory. Returns cleanup function."""
    orig = {
        "config_dir": app_mod.DEFAULT_CONFIG_DIR,
        "config_file": app_mod.DEFAULT_CONFIG_FILE,
        "baseline_dir": app_mod.DEFAULT_BASELINE_DIR,
        "log_file": app_mod.DEFAULT_LOG_FILE,
        "engine": app_mod.monitoring_engine,
    }

    app_mod.DEFAULT_CONFIG_DIR = Path(tmp_dir)
    app_mod.DEFAULT_CONFIG_FILE = Path(config_path)
    app_mod.DEFAULT_BASELINE_DIR = Path(tmp_dir) / "baselines"
    app_mod.DEFAULT_LOG_FILE = Path(tmp_dir) / "changes.log"
    app_mod.monitoring_engine = None
    app_mod.app.config["TESTING"] = True

    def cleanup():
        app_mod.DEFAULT_CONFIG_DIR = orig["config_dir"]
        app_mod.DEFAULT_CONFIG_FILE = orig["config_file"]
        app_mod.DEFAULT_BASELINE_DIR = orig["baseline_dir"]
        app_mod.DEFAULT_LOG_FILE = orig["log_file"]
        app_mod.monitoring_engine = orig["engine"]

    return cleanup


# ---------------------------------------------------------------------------
# Property 1 — Settings page accessible with invalid credentials
# ---------------------------------------------------------------------------

class TestSettingsPageWithInvalidCredentials:
    """
    **Validates: Requirements 2.1, 2.2**

    Property 1: Fault Condition — Settings Page Inaccessible With Invalid Credentials
    """

    @given(
        username=credential_text,
        password=credential_text,
        error=pfsense_errors,
    )
    @hyp_settings(
        max_examples=5,
        deadline=60000,
        suppress_health_check=[HealthCheck.too_slow],
    )
    def test_settings_page_renders_with_invalid_credentials(
        self, username, password, error
    ):
        """
        **Validates: Requirements 2.1, 2.2**

        EXPECTED TO FAIL on unfixed code because settings_page() passes
        settings=None to the template when get_monitoring_engine() raises.
        """
        tmp_dir = tempfile.mkdtemp()
        try:
            host = "https://firewall.local"
            config_path = _make_temp_config(tmp_dir, host, username, password)
            cleanup = _setup_app(tmp_dir, config_path)

            try:
                with patch.object(PFSenseClient, "__init__", side_effect=error):
                    import base64
                    with app_mod.app.test_client() as client:
                        creds = base64.b64encode(b"admin:admin").decode()
                        resp = client.get(
                            "/settings",
                            headers={"Authorization": f"Basic {creds}"},
                        )

                html = resp.data.decode("utf-8")

                # 1) settings must NOT be None — "Settings not loaded" means bug
                assert "Settings not loaded" not in html, (
                    "BUG CONFIRMED: settings=None was passed to template; "
                    "all forms are hidden."
                )

                # 2) Configuration form tabs must be present
                for tab_id in [
                    "connection-tab",
                    "monitoring-tab",
                    "enforcement-tab",
                    "syslog-tab",
                    "session-tab",
                    "advanced-tab",
                ]:
                    assert tab_id in html, (
                        f"BUG CONFIRMED: tab '{tab_id}' missing from rendered page."
                    )

                # 3) Connection form fields must be present
                assert "pfsense_host" in html, "Connection host field missing"
                assert "pfsense_username" in html, "Connection username field missing"

                # 4) A warning/danger flash message should be present
                assert "warning" in html.lower() or "danger" in html.lower(), (
                    "No warning/danger flash message about pfSense connection failure."
                )

            finally:
                cleanup()

        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Property 2 (stale client) — perform_scan uses updated credentials
# ---------------------------------------------------------------------------

class TestStaleClientCredentialRefresh:
    """
    **Validates: Requirements 2.3**

    When the monitoring engine is running and credentials are updated on disk,
    perform_scan() must use the NEW credentials, not the stale ones cached
    in self.pfsense_client.
    """

    @given(
        old_user=credential_text,
        old_pass=credential_text,
        new_user=credential_text,
        new_pass=credential_text,
    )
    @hyp_settings(
        max_examples=5,
        deadline=60000,
        suppress_health_check=[HealthCheck.too_slow],
    )
    def test_perform_scan_uses_updated_credentials(
        self, old_user, old_pass, new_user, new_pass
    ):
        """
        **Validates: Requirements 2.3**

        EXPECTED TO FAIL on unfixed code because perform_scan() reloads
        self.settings but never recreates self.pfsense_client.
        """
        assume(old_user != new_user or old_pass != new_pass)

        tmp_dir = tempfile.mkdtemp()
        try:
            host = "https://firewall.local"
            config_path = _make_temp_config(tmp_dir, host, old_user, old_pass)
            baselines_dir = Path(tmp_dir) / "baselines"

            os.environ["DCM_DATA_DIR"] = tmp_dir

            # Create a mock PFSenseClient with OLD credentials
            mock_client = MagicMock(spec=PFSenseClient)
            mock_client.host = host
            mock_client.username = old_user
            mock_client.password = old_pass
            mock_client.get_config.return_value = {
                "system": {},
                "interfaces": {},
                "firewall": {"rules": [], "nat": {}},
                "users": [],
                "version": "2.7.0",
            }

            mock_config_mgr = MagicMock()
            mock_config_mgr.storage_path = str(baselines_dir)
            mock_config_mgr.load_baseline.return_value = {
                "system": {},
                "interfaces": {},
                "firewall": {"rules": [], "nat": {}},
                "users": [],
                "version": "2.7.0",
            }
            mock_config_mgr.compare_configs.return_value = ConfigDiff(
                has_changes=False,
                rules_changed=[],
                users_changed=[],
                interfaces_changed=[],
                system_settings_changed=[],
                nat_rules_changed=[],
                timestamp=datetime.utcnow(),
            )

            mock_logger = MagicMock()

            sm = SettingsManager(config_path)
            old_settings = sm.load_settings()

            engine = MonitoringEngine(
                pfsense_client=mock_client,
                config_manager=mock_config_mgr,
                settings=old_settings,
                logger_instance=mock_logger,
            )

            # Update credentials on disk
            new_settings = sm.load_settings()
            new_settings.pfsense_username = new_user
            new_settings.pfsense_password = new_pass
            sm.save_settings(new_settings)

            # Perform scan — should pick up new credentials
            engine.perform_scan()

            # Assert pfsense_client now uses new credentials
            assert engine.pfsense_client.username == new_user, (
                f"BUG CONFIRMED: pfsense_client still uses old username "
                f"'{engine.pfsense_client.username}' instead of '{new_user}'"
            )
            assert engine.pfsense_client.password == new_pass, (
                f"BUG CONFIRMED: pfsense_client still uses old password"
            )

        finally:
            os.environ.pop("DCM_DATA_DIR", None)
            shutil.rmtree(tmp_dir, ignore_errors=True)
