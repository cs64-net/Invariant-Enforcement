"""
Unit tests for Activity Log API endpoints.

Tests the /api/activity-logs and /api/activity-logs/stats endpoints
including authentication, validation, pagination, and response structure.
"""

import json
import os
import tempfile
import base64

import pytest

# Werkzeug 3.x compat: force pbkdf2 before importing the app module.
import werkzeug.security as _ws

_orig_gen = _ws.generate_password_hash


def _compat_gen(password, method="pbkdf2:sha256", salt_length=16):
    return _orig_gen(password, method=method, salt_length=salt_length)


_ws.generate_password_hash = _compat_gen

from dcm_pfsense_apt_manager.web.app import app
from dcm_pfsense_apt_manager.core.firewall_registry import FirewallRegistry

AUTH_HEADER = {
    "Authorization": "Basic " + base64.b64encode(b"admin:admin").decode(),
}


@pytest.fixture()
def activity_log_env(tmp_path):
    """Set up a temporary FirewallRegistry with optional log files.

    Returns a helper that can create firewalls with NDJSON log entries.
    """
    registry = FirewallRegistry(str(tmp_path))

    class Env:
        def __init__(self):
            self.registry = registry
            self.tmp_path = tmp_path

        def add_firewall_with_logs(self, name, host, entries):
            """Register a firewall and write NDJSON log entries for it."""
            fw = self.registry.add_firewall(name=name, host=host)
            if entries:
                log_file = self.registry.get_log_file(fw.id)
                log_file.parent.mkdir(parents=True, exist_ok=True)
                with open(log_file, "w") as f:
                    for entry in entries:
                        f.write(json.dumps(entry) + "\n")
            return fw

    return Env()


@pytest.fixture()
def client_with_logs(activity_log_env):
    """Flask test client with a populated FirewallRegistry injected."""
    import dcm_pfsense_apt_manager.web.app as app_module

    original_registry = app_module.firewall_registry
    app_module.firewall_registry = activity_log_env.registry

    # Add two firewalls with known log entries
    activity_log_env.add_firewall_with_logs(
        "Office FW", "https://10.0.0.1",
        [
            {"timestamp": "2024-01-15T10:00:00", "event_type": "change_detected", "severity": "warning", "details": {"component": "filter_rules"}},
            {"timestamp": "2024-01-15T09:00:00", "event_type": "enforcement", "severity": "info", "details": {"action": "applied"}},
            {"timestamp": "2024-01-15T08:00:00", "event_type": "error", "severity": "critical", "details": {"message": "connection timeout"}},
        ],
    )
    activity_log_env.add_firewall_with_logs(
        "Branch FW", "https://10.0.1.1",
        [
            {"timestamp": "2024-01-15T11:00:00", "event_type": "baseline_update", "severity": "info", "details": {"label": "v2"}},
            {"timestamp": "2024-01-15T07:00:00", "event_type": "change_detected", "severity": "warning", "details": {"component": "nat_rules"}},
        ],
    )

    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client

    app_module.firewall_registry = original_registry


@pytest.fixture()
def empty_client(activity_log_env):
    """Flask test client with an empty FirewallRegistry (no firewalls)."""
    import dcm_pfsense_apt_manager.web.app as app_module

    original_registry = app_module.firewall_registry
    app_module.firewall_registry = activity_log_env.registry

    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client

    app_module.firewall_registry = original_registry


# ---------------------------------------------------------------------------
# GET /api/activity-logs — response structure
# ---------------------------------------------------------------------------


def test_get_activity_logs_returns_200_with_correct_structure(client_with_logs):
    """GET /api/activity-logs returns 200 with entries, total, page, per_page, pages, count."""
    resp = client_with_logs.get("/api/activity-logs", headers=AUTH_HEADER)
    assert resp.status_code == 200
    data = resp.get_json()
    for key in ("entries", "total", "page", "per_page", "pages", "count"):
        assert key in data, f"Missing key: {key}"
    assert isinstance(data["entries"], list)
    assert data["total"] == 5
    assert data["count"] == 5
    assert data["page"] == 1


# ---------------------------------------------------------------------------
# GET /api/activity-logs/stats — response structure
# ---------------------------------------------------------------------------


def test_get_activity_stats_returns_200_with_correct_structure(client_with_logs):
    """GET /api/activity-logs/stats returns 200 with event type counts and total."""
    resp = client_with_logs.get("/api/activity-logs/stats", headers=AUTH_HEADER)
    assert resp.status_code == 200
    data = resp.get_json()
    for key in ("change_detected", "enforcement", "error", "baseline_update", "total"):
        assert key in data, f"Missing key: {key}"
    assert data["change_detected"] == 2
    assert data["enforcement"] == 1
    assert data["error"] == 1
    assert data["baseline_update"] == 1
    assert data["total"] == 5


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------


def test_unauthenticated_activity_logs_returns_401(client_with_logs):
    """Unauthenticated GET /api/activity-logs returns 401."""
    resp = client_with_logs.get("/api/activity-logs")
    assert resp.status_code == 401


def test_unauthenticated_activity_stats_returns_401(client_with_logs):
    """Unauthenticated GET /api/activity-logs/stats returns 401."""
    resp = client_with_logs.get("/api/activity-logs/stats")
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Validation — invalid event_type
# ---------------------------------------------------------------------------


def test_invalid_event_type_returns_400(client_with_logs):
    """Invalid event_type query param returns 400."""
    resp = client_with_logs.get(
        "/api/activity-logs?event_type=bogus", headers=AUTH_HEADER
    )
    assert resp.status_code == 400
    data = resp.get_json()
    assert "error" in data
    assert "bogus" in data["error"]


# ---------------------------------------------------------------------------
# Validation — invalid severity
# ---------------------------------------------------------------------------


def test_invalid_severity_returns_400(client_with_logs):
    """Invalid severity query param returns 400."""
    resp = client_with_logs.get(
        "/api/activity-logs?severity=extreme", headers=AUTH_HEADER
    )
    assert resp.status_code == 400
    data = resp.get_json()
    assert "error" in data
    assert "extreme" in data["error"]


# ---------------------------------------------------------------------------
# Empty state — no firewalls
# ---------------------------------------------------------------------------


def test_empty_state_returns_empty_result(empty_client):
    """No firewalls registered returns empty entries and zero total."""
    resp = empty_client.get("/api/activity-logs", headers=AUTH_HEADER)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["entries"] == []
    assert data["total"] == 0
    assert data["count"] == 0
    assert data["pages"] == 0


def test_empty_state_stats_returns_zeros(empty_client):
    """No firewalls registered returns zero counts in stats."""
    resp = empty_client.get("/api/activity-logs/stats", headers=AUTH_HEADER)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total"] == 0
    assert data["change_detected"] == 0
    assert data["enforcement"] == 0
    assert data["error"] == 0
    assert data["baseline_update"] == 0


# ---------------------------------------------------------------------------
# Pagination clamping
# ---------------------------------------------------------------------------


def test_page_clamped_to_min_1(client_with_logs):
    """page=0 is clamped to 1."""
    resp = client_with_logs.get(
        "/api/activity-logs?page=0", headers=AUTH_HEADER
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["page"] == 1


def test_per_page_clamped_to_max_200(client_with_logs):
    """per_page=999 is clamped to 200."""
    resp = client_with_logs.get(
        "/api/activity-logs?per_page=999", headers=AUTH_HEADER
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["per_page"] == 200


def test_per_page_clamped_to_min_1(client_with_logs):
    """per_page=0 is clamped to 1."""
    resp = client_with_logs.get(
        "/api/activity-logs?per_page=0", headers=AUTH_HEADER
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["per_page"] == 1
