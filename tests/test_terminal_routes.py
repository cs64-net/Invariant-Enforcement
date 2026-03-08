"""Property-based tests for the dashboard template rendering.

Tests correctness properties from the SSH Web Terminal design document
related to dashboard button visibility, disabled state, and URL construction.
"""

from unittest.mock import MagicMock

from flask import Flask, Blueprint
from hypothesis import given, settings, assume
from hypothesis import strategies as st


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

st_monitoring_running = st.booleans()
st_enforcement_enabled = st.booleans()

# Strategy for SSH credential combinations
st_ssh_username = st.text(min_size=0, max_size=20)
st_ssh_password = st.text(min_size=0, max_size=20)
st_ssh_private_key = st.text(min_size=0, max_size=40)

# Strategy for host addresses (non-empty strings for valid hosts)
st_host = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789.-"),
    min_size=0,
    max_size=30,
)


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

def _make_app():
    """Create a minimal Flask app with the dashboard template loadable."""
    import os
    template_dir = os.path.join(
        os.path.dirname(__file__),
        "..",
        "dcm_pfsense_apt_manager",
        "web",
        "templates",
    )
    app = Flask(__name__, template_folder=os.path.abspath(template_dir))
    app.secret_key = "test-secret-key"
    app.config["TESTING"] = True

    # Register a dummy 'auth' blueprint with the endpoints base.html needs
    auth_bp = Blueprint("auth", __name__)

    @auth_bp.route("/logout")
    def logout():
        return ""

    @auth_bp.route("/change-password", methods=["POST"])
    def change_password():
        return ""

    app.register_blueprint(auth_bp, url_prefix="/auth")
    return app


def _render_dashboard(app, **ctx):
    """Render the dashboard.html template with the given context variables.

    Provides sensible defaults so the template doesn't crash on missing vars.
    """
    # Build a mock status object
    status = MagicMock()
    status.running = ctx.get("monitoring_running", False)
    status.last_scan_time = None
    status.failure_count = 0

    # Build a mock settings object
    mock_settings = MagicMock()
    mock_settings.enforcement_enabled = ctx.get("enforcement_enabled", False)
    mock_settings.scan_frequency_seconds = 60
    mock_settings.enforcement_frequency_seconds = 300
    mock_settings.enforcement_method = "ssh"
    mock_settings.pfsense_host = ctx.get("fw_host", "")
    mock_settings.syslog_enabled = False
    mock_settings.baseline_id = "abcdef1234567890abcdef"

    defaults = {
        "settings": mock_settings,
        "status": status,
        "recent_logs": [],
        "firewall_id": ctx.get("firewall_id", "fw-test"),
        "has_ssh_credentials": ctx.get("has_ssh_credentials", True),
        "has_host": ctx.get("has_host", True),
        "fw_host": ctx.get("fw_host", ""),
        "ssh_keep_alive": ctx.get("ssh_keep_alive", False),
    }
    defaults.update(ctx)

    with app.test_request_context():
        from flask import render_template
        return render_template("dashboard.html", **defaults)


# ---------------------------------------------------------------------------
# Property 1: Dashboard buttons visible regardless of monitoring/enforcement state
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 1: Dashboard buttons visible regardless of monitoring/enforcement state
@given(
    monitoring_running=st_monitoring_running,
    enforcement_enabled=st_enforcement_enabled,
    has_ssh_credentials=st.booleans(),
    has_host=st.booleans(),
)
@settings(max_examples=100, deadline=None)
def test_dashboard_buttons_visible_regardless_of_state(
    monitoring_running, enforcement_enabled, has_ssh_credentials, has_host
):
    """For any combination of monitoring state (running/stopped) and enforcement
    state (enabled/disabled), the rendered dashboard HTML SHALL contain both
    the 'SSH Terminal' button and the 'Web Interface' button.

    **Validates: Requirements 1.3, 2.3**
    """
    app = _make_app()
    html = _render_dashboard(
        app,
        monitoring_running=monitoring_running,
        enforcement_enabled=enforcement_enabled,
        has_ssh_credentials=has_ssh_credentials,
        has_host=has_host,
    )

    # Both buttons must always be present in the rendered HTML
    assert "SSH Terminal" in html, (
        f"SSH Terminal button missing when monitoring_running={monitoring_running}, "
        f"enforcement_enabled={enforcement_enabled}"
    )
    assert "Web Interface" in html, (
        f"Web Interface button missing when monitoring_running={monitoring_running}, "
        f"enforcement_enabled={enforcement_enabled}"
    )

    # Verify the buttons have the correct icons
    assert "bi-terminal" in html, "SSH Terminal button missing terminal icon"
    assert "bi-globe" in html, "Web Interface button missing globe icon"


# ---------------------------------------------------------------------------
# Property 2: Button disabled state reflects settings
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 2: Button disabled state reflects settings
@given(
    ssh_username=st_ssh_username,
    ssh_password=st_ssh_password,
    ssh_private_key=st_ssh_private_key,
    host=st_host,
)
@settings(max_examples=100, deadline=None)
def test_button_disabled_state_reflects_settings(
    ssh_username, ssh_password, ssh_private_key, host
):
    """For any Settings object, the SSH Terminal button SHALL always be enabled
    (clickable) regardless of credential state — connection errors are shown
    in the terminal itself. The Web Interface button SHALL be disabled if and
    only if pfsense_host is empty.

    **Validates: Requirements 1.4, 2.4**
    """
    has_ssh_credentials = bool(
        ssh_username and (ssh_password or ssh_private_key)
    )
    has_host = bool(host.strip())

    app = _make_app()
    html = _render_dashboard(
        app,
        has_ssh_credentials=has_ssh_credentials,
        has_host=has_host,
        fw_host=host.strip(),
    )

    # --- SSH Terminal button: always enabled regardless of credentials ---
    assert 'id="sshTerminalBtn"' in html, (
        "SSH Terminal button should always be enabled (have id)"
    )
    assert 'onclick="toggleTerminalPanel()"' in html, (
        "SSH Terminal button should always have onclick handler"
    )

    # --- Web Interface button ---
    if has_host:
        assert 'id="webInterfaceBtn"' in html, (
            "Web Interface button should be enabled (have id) when host exists"
        )
        assert 'onclick="openWebInterface()"' in html, (
            "Web Interface button should have onclick when host exists"
        )
    else:
        assert "Firewall host must be configured" in html, (
            "Web Interface button should show host tooltip when disabled"
        )


# ---------------------------------------------------------------------------
# Property 3: Web interface URL construction
# ---------------------------------------------------------------------------


# Feature: ssh-web-terminal, Property 3: Web interface URL construction
@given(
    host=st.text(
        alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789.-"),
        min_size=1,
        max_size=30,
    ),
)
@settings(max_examples=100, deadline=None)
def test_web_interface_url_construction(host):
    """For any non-empty firewall host address from Settings, the constructed
    web interface URL SHALL equal https://<host>/, and clicking the Web
    Interface button SHALL target _blank (new tab).

    **Validates: Requirements 2.5**
    """
    host = host.strip()
    assume(len(host) > 0)

    app = _make_app()
    html = _render_dashboard(
        app,
        has_host=True,
        fw_host=host,
    )

    # The JavaScript function openWebInterface() constructs:
    #   window.open('https://' + fwHost + '/', '_blank')
    # Verify fwHost is correctly injected into the page
    assert host in html, (
        f"Host '{host}' should appear in the rendered HTML for URL construction"
    )

    # Verify the openWebInterface function is present with the correct pattern
    assert "window.open('https://' + fwHost + '/', '_blank')" in html or \
           'window.open(\'https://\' + fwHost + \'/\', \'_blank\')' in html, (
        "openWebInterface should construct URL as https://<host>/ and open in _blank"
    )

    # Verify the button targets a new tab (via onclick calling openWebInterface)
    assert 'onclick="openWebInterface()"' in html, (
        "Web Interface button should call openWebInterface() on click"
    )
