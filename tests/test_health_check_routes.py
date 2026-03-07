"""
Property-based tests for Health Check API routes.

Tests Properties 6, 7, 8 from the background-health-checks design.
Uses hypothesis for property-based testing with @settings(max_examples=100).
"""

import tempfile
import time

import pytest
from hypothesis import given, settings, HealthCheck as HypHealthCheck
from hypothesis import strategies as st

# Werkzeug 3.x compat: force pbkdf2 before importing the app module.
import werkzeug.security as _ws

_orig_gen = _ws.generate_password_hash


def _compat_gen(password, method="pbkdf2:sha256", salt_length=16):
    return _orig_gen(password, method=method, salt_length=salt_length)


_ws.generate_password_hash = _compat_gen

from flask import Flask
from dcm_pfsense_apt_manager.core.health_check_cache import (
    HealthCheckCache,
    HealthCheckResult,
)
from dcm_pfsense_apt_manager.core.firewall_registry import FirewallRegistry
from dcm_pfsense_apt_manager.web.health_check_routes import health_check_bp

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

STATUSES = ["online", "offline", "error"]
CHECK_TYPES = ["ssh", "http"]

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------


def st_fw_id():
    """Generate a short firewall ID."""
    return st.text(
        alphabet="abcdefghijklmnopqrstuvwxyz0123456789",
        min_size=2,
        max_size=10,
    )


def st_health_check_result():
    """Generate a random HealthCheckResult with a non-pending status."""
    return st.builds(
        HealthCheckResult,
        status=st.sampled_from(STATUSES),
        timestamp=st.floats(min_value=1_000_000_000.0, max_value=time.time()),
        error=st.one_of(st.none(), st.text(min_size=1, max_size=50)),
        extra=st.one_of(
            st.none(),
            st.fixed_dictionaries({"port": st.integers(min_value=1, max_value=65535)}),
        ),
    )


# ---------------------------------------------------------------------------
# Helper to build a fresh Flask test app
# ---------------------------------------------------------------------------


def _make_app(tmp_dir):
    """Create a minimal Flask app with health_check_bp, fresh cache and registry."""
    app = Flask(__name__)
    app.config["TESTING"] = True

    registry = FirewallRegistry(str(tmp_dir))
    cache = HealthCheckCache()

    app.config["health_check_cache"] = cache
    app.config["firewall_registry"] = registry

    app.register_blueprint(health_check_bp)
    return app, registry, cache


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 6: Single-firewall API response completeness
# Validates: Requirements 6.1, 6.4
# ---------------------------------------------------------------------------


class TestSingleFirewallAPIResponseCompleteness:
    """Property 6: For any firewall with cached results, GET /api/health-checks/<fw_id>
    returns a response containing fw_id, and for each check type: status (one of
    online/offline/error/pending), timestamp, age_seconds (non-negative), and error."""

    @settings(max_examples=100)
    @given(
        ssh_result=st_health_check_result(),
        http_result=st_health_check_result(),
    )
    def test_single_firewall_response_completeness(
        self, tmp_path_factory, ssh_result, http_result
    ):
        # Feature: background-health-checks, Property 6: Single-firewall API response completeness
        tmp_dir = tmp_path_factory.mktemp("hc_routes")
        app, registry, cache = _make_app(tmp_dir)

        fw = registry.add_firewall(name="testfw", host="https://10.0.0.1")

        cache.update(fw.id, "ssh", ssh_result)
        cache.update(fw.id, "http", http_result)

        with app.test_client() as client:
            resp = client.get(f"/api/health-checks/{fw.id}")
            assert resp.status_code == 200

            data = resp.get_json()

            # Must include fw_id
            assert data["fw_id"] == fw.id

            # Each check type must have required fields
            for check_type in CHECK_TYPES:
                check_data = data[check_type]
                assert "status" in check_data
                assert check_data["status"] in ("online", "offline", "error", "pending")
                assert "timestamp" in check_data
                assert "age_seconds" in check_data
                assert "error" in check_data

                # age_seconds must be non-negative when not pending
                if check_data["status"] != "pending":
                    assert check_data["age_seconds"] is not None
                    assert check_data["age_seconds"] >= 0


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 7: Bulk API returns all cached firewalls
# Validates: Requirements 6.2
# ---------------------------------------------------------------------------


class TestBulkAPIReturnsAllCachedFirewalls:
    """Property 7: For any set of N firewalls with cached results, GET /api/health-checks
    returns exactly N entries in the firewalls object, each with ssh and http."""

    @settings(max_examples=100)
    @given(
        n=st.integers(min_value=0, max_value=5),
    )
    def test_bulk_api_returns_all_cached_firewalls(self, tmp_path_factory, n):
        # Feature: background-health-checks, Property 7: Bulk API returns all cached firewalls
        tmp_dir = tmp_path_factory.mktemp("hc_bulk")
        app, registry, cache = _make_app(tmp_dir)

        fw_ids = []
        for i in range(n):
            fw = registry.add_firewall(name=f"fw{i}", host=f"https://10.0.{i}.1")
            fw_ids.append(fw.id)
            cache.update(
                fw.id, "ssh",
                HealthCheckResult(status="online", timestamp=time.time()),
            )
            cache.update(
                fw.id, "http",
                HealthCheckResult(status="online", timestamp=time.time()),
            )

        with app.test_client() as client:
            resp = client.get("/api/health-checks")
            assert resp.status_code == 200

            data = resp.get_json()
            firewalls = data["firewalls"]

            # Must contain exactly N entries
            assert len(firewalls) == n

            # Each entry must have ssh and http
            for fw_id in fw_ids:
                assert fw_id in firewalls
                assert "ssh" in firewalls[fw_id]
                assert "http" in firewalls[fw_id]


# ---------------------------------------------------------------------------
# Feature: background-health-checks, Property 8: Unknown firewall returns 404
# Validates: Requirements 6.6
# ---------------------------------------------------------------------------


class TestUnknownFirewallReturns404:
    """Property 8: For any string that is not a registered firewall ID,
    GET /api/health-checks/<fw_id> returns HTTP 404 with an error message."""

    @settings(max_examples=100)
    @given(
        unknown_id=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyz0123456789",
            min_size=2,
            max_size=12,
        ),
    )
    def test_unknown_firewall_returns_404(self, tmp_path_factory, unknown_id):
        # Feature: background-health-checks, Property 8: Unknown firewall returns 404
        tmp_dir = tmp_path_factory.mktemp("hc_404")
        app, registry, cache = _make_app(tmp_dir)

        with app.test_client() as client:
            resp = client.get(f"/api/health-checks/{unknown_id}")
            assert resp.status_code == 404

            data = resp.get_json()
            assert data["success"] is False
            assert "error" in data
            assert isinstance(data["error"], str)
            assert len(data["error"]) > 0
