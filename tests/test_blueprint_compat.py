"""
Property-based test for URL path preservation after Blueprint refactoring.

Feature: backend-concurrency-scaling, Property 14: URL path preservation after refactoring

Verifies that all pre-refactoring URL paths and HTTP methods remain registered
and routable after the monolithic app.py was split into domain-specific Blueprints.
"""

import pytest
from hypothesis import given, settings, assume
from hypothesis import strategies as st

# Werkzeug 3.x uses scrypt by default which isn't available in Python 3.8.
# Patch generate_password_hash to use pbkdf2 before importing the app module.
import werkzeug.security as _ws
_orig_gen = _ws.generate_password_hash
def _compat_gen(password, method="pbkdf2:sha256", salt_length=16):
    return _orig_gen(password, method=method, salt_length=salt_length)
_ws.generate_password_hash = _compat_gen

from dcm_pfsense_apt_manager.web.app import app


# ---------------------------------------------------------------------------
# Known routes: (path, methods) that must exist after refactoring.
# Paths with <param> use Werkzeug converter syntax.
# Methods listed are the ones explicitly declared (Flask adds HEAD/OPTIONS
# automatically for GET routes, so we only check the declared ones).
# ---------------------------------------------------------------------------

KNOWN_ROUTES = [
    # ── app.py core routes ──────────────────────────────────────────────
    ("/sounds/<path:filename>", {"GET"}),
    ("/assets/logo.svg", {"GET"}),
    ("/assets/logo.png", {"GET"}),
    ("/api/health", {"GET"}),
    ("/api/sounds/triggers", {"GET"}),
    ("/api/notifications", {"GET"}),
    ("/api/notifications/mark-read", {"POST"}),
    ("/", {"GET"}),
    ("/task-queue", {"GET"}),
    ("/activity-log", {"GET"}),
    ("/guide", {"GET"}),
    ("/api/firewalls/test", {"POST"}),
    ("/api/firewalls/add", {"POST"}),
    ("/api/firewalls/<fw_id>/update", {"POST"}),
    ("/api/firewalls/<fw_id>/remove", {"POST"}),
    ("/api/firewalls/<fw_id>/status", {"GET"}),
    ("/api/firewalls/<fw_id>/live-check", {"GET"}),
    ("/fw/<fw_id>/", {"GET"}),
    ("/fw/<fw_id>/baseline", {"GET"}),
    ("/fw/<fw_id>/logs", {"GET"}),
    ("/fw/<fw_id>/sessions-audit", {"GET"}),
    ("/fw/<fw_id>/diff-viewer", {"GET"}),
    ("/fw/<fw_id>/hardening", {"GET"}),
    ("/baseline", {"GET"}),
    ("/logs", {"GET"}),
    ("/sessions-audit", {"GET"}),
    ("/init", {"GET", "POST"}),
    ("/settings", {"GET", "POST"}),
    ("/settings/connection", {"POST"}),
    ("/api/test-pfsense", {"POST"}),
    ("/api/scan", {"POST"}),
    ("/api/diff", {"GET"}),
    ("/diff-viewer", {"GET"}),
    ("/api/enforce", {"POST"}),
    ("/api/enforce/stream", {"GET"}),
    ("/api/status", {"GET"}),
    ("/api/reset", {"POST"}),
    ("/api/factory-reset", {"POST"}),
    ("/api/recent-activity", {"GET"}),
    ("/api/update-credentials", {"POST"}),
    ("/api/test-ssh", {"POST"}),
    ("/api/test-syslog", {"POST"}),
    ("/api/connectivity/http", {"GET"}),
    ("/api/connectivity/ssh", {"GET"}),

    # ── hardening_bp routes ─────────────────────────────────────────────
    ("/hardening", {"GET"}),
    ("/api/hardening/check-ssh-status", {"GET"}),
    ("/api/hardening/check-gui-settings", {"GET"}),
    ("/api/hardening/check-antilockout", {"GET"}),
    ("/api/hardening/check-users", {"GET"}),
    ("/api/hardening/check-console-menu", {"GET"}),
    ("/api/hardening/check-console-password", {"GET"}),
    ("/api/hardening/check-ssh-keys", {"GET"}),
    ("/api/hardening/remove-ssh-keys", {"POST"}),
    ("/api/hardening/check-crontab", {"GET"}),
    ("/api/hardening/change-root-password", {"POST"}),
    ("/api/hardening/check-sshd-config", {"GET"}),
    ("/api/hardening/pfctl-rules", {"GET"}),
    ("/api/hardening/pfctl-anchors", {"GET"}),
    ("/api/hardening/pfctl-states", {"GET"}),
    ("/api/pfctl/status", {"GET"}),
    ("/api/pfctl/toggle", {"POST"}),
    ("/api/hardening/check-dns-service", {"GET"}),
    ("/api/hardening/check-ntp-service", {"GET"}),
    ("/api/hardening/check-web-redirect", {"GET"}),
    ("/api/hardening/check-aliases", {"GET"}),
    ("/api/hardening/check-wan-access", {"GET"}),
    ("/api/hardening/active-sessions", {"GET"}),
    ("/api/hardening/check-system-users", {"GET"}),
    ("/api/hardening/firewall/create-baseline", {"POST"}),
    ("/api/hardening/firewall/baseline-info", {"GET"}),
    ("/api/hardening/firewall/baseline-history", {"GET"}),
    ("/api/hardening/firewall/compare-baseline", {"GET"}),
    ("/api/hardening/firewall/download-baseline", {"GET"}),
    ("/api/hardening/firewall/detect-hidden-anchors", {"GET"}),
    ("/api/hardening/firewall/toggle-monitoring", {"POST"}),
    ("/api/hardening/firewall/pfctl-history", {"GET"}),
    ("/api/hardening/php/create-baseline", {"POST"}),
    ("/api/hardening/php/lock-baseline", {"POST"}),
    ("/api/hardening/php/baseline-info", {"GET"}),
    ("/api/hardening/php/baseline-history", {"GET"}),
    ("/api/hardening/php/compare-baseline", {"GET"}),
    ("/api/hardening/php/download-baseline", {"GET"}),
    ("/api/hardening/php/scan-suspicious", {"GET"}),
    ("/api/hardening/firewall/detect-hidden-rules", {"GET"}),
    ("/api/hardening/firewall/rule-comparison", {"GET"}),
    ("/api/hardening/firewall/export-analysis", {"GET"}),
    ("/api/hardening/firewall/gui-rules", {"GET"}),
    ("/api/hardening/firewall/schedules", {"GET"}),
    ("/api/hardening/whitelist/list", {"GET"}),
    ("/api/hardening/whitelist/status", {"GET"}),
    ("/api/hardening/whitelist/add", {"POST"}),
    ("/api/hardening/whitelist/remove", {"POST"}),
    ("/api/hardening/whitelist/clear", {"POST"}),

    # ── sessions_bp routes ──────────────────────────────────────────────
    ("/api/hardening/sessions/live", {"GET"}),
    ("/api/hardening/sessions/history", {"GET"}),
    ("/api/hardening/sessions/clear-history", {"POST"}),
    ("/api/hardening/sessions/add-known-ip", {"POST"}),
    ("/api/hardening/sessions/remove-known-ip", {"POST"}),
    ("/api/hardening/sessions/kick", {"POST"}),
    ("/api/hardening/sessions/block-ip", {"POST"}),
    ("/api/hardening/sessions/unblock-ip", {"POST"}),
    ("/api/hardening/sessions/settings", {"GET", "POST"}),
    ("/api/sessions/current", {"GET"}),
    ("/api/sessions/notifications", {"GET"}),
    ("/api/sessions/history", {"GET"}),
    ("/api/sessions/kick", {"POST"}),
    ("/api/sessions/audit", {"GET"}),

    # ── blocklist_bp routes ─────────────────────────────────────────────
    ("/api/hardening/blocklist/diagnose", {"GET"}),
    ("/api/hardening/blocklist/status", {"GET"}),
    ("/api/hardening/blocklist/initialize", {"POST"}),
    ("/api/hardening/blocklist/add", {"POST"}),
    ("/api/hardening/blocklist/remove", {"POST"}),
    ("/api/hardening/blocklist/clear", {"POST"}),
    ("/api/hardening/blocklist/audit-log", {"GET"}),
    ("/api/hardening/blocklist/active-ips", {"GET"}),
    ("/api/hardening/blocklist/remove-from-firewall", {"POST"}),

    # ── baseline_bp routes ──────────────────────────────────────────────
    ("/api/baseline/capture", {"POST"}),
    ("/api/baselines", {"GET"}),
    ("/api/diff/baselines", {"GET"}),
    ("/api/baseline/download/<baseline_id>", {"GET"}),

    # ── monitoring_bp routes ────────────────────────────────────────────
    ("/api/monitoring/start", {"POST"}),
    ("/api/monitoring/stop", {"POST"}),
    ("/api/settings/enforcement", {"POST"}),
    ("/api/reconnect", {"POST"}),

    # ── task_bp routes (new, but must be registered) ────────────────────
    ("/api/tasks/<task_id>", {"GET"}),
    ("/api/tasks", {"GET"}),
    ("/api/tasks/stats", {"GET"}),
    ("/api/fw/<fw_id>/tasks", {"GET"}),

    # ── global settings routes ─────────────────────────────────────────
    ("/api/global-settings", {"GET", "POST"}),
    ("/api/welcome-dismiss", {"POST"}),

    # ── bulk operation routes ───────────────────────────────────────────
    ("/api/bulk/monitoring/start", {"POST"}),
    ("/api/bulk/monitoring/stop", {"POST"}),
    ("/api/bulk/enforcement", {"POST"}),
    ("/api/bulk/baseline/capture", {"POST"}),
    ("/api/bulk/scan", {"POST"}),

    # ── fw_bp routes (prefixed with /fw/<fw_id>) ────────────────────────
    ("/fw/<fw_id>/settings", {"GET", "POST"}),
    ("/fw/<fw_id>/settings/connection", {"POST"}),
    ("/fw/<fw_id>/api/test-pfsense", {"POST"}),
    ("/fw/<fw_id>/api/scan", {"POST"}),
    ("/fw/<fw_id>/api/enforce", {"POST"}),
    ("/fw/<fw_id>/api/status", {"GET"}),
    ("/fw/<fw_id>/api/baseline/capture", {"POST"}),
    ("/fw/<fw_id>/api/baselines", {"GET"}),
    ("/fw/<fw_id>/api/monitoring/start", {"POST"}),
    ("/fw/<fw_id>/api/monitoring/stop", {"POST"}),
    ("/fw/<fw_id>/api/settings/enforcement", {"POST"}),
    ("/fw/<fw_id>/api/reconnect", {"POST"}),
    ("/fw/<fw_id>/api/recent-activity", {"GET"}),
    ("/fw/<fw_id>/api/connectivity/http", {"GET"}),
    ("/fw/<fw_id>/api/connectivity/ssh", {"GET"}),
    ("/fw/<fw_id>/api/test-ssh", {"POST"}),
    ("/fw/<fw_id>/api/test-syslog", {"POST"}),
    ("/fw/<fw_id>/api/diff", {"GET"}),
    ("/fw/<fw_id>/api/reset", {"POST"}),
    ("/fw/<fw_id>/api/enforce/stream", {"GET"}),
    ("/fw/<fw_id>/api/update-credentials", {"POST"}),
    ("/fw/<fw_id>/api/hardening/<path:subpath>", {"GET", "POST"}),
    ("/fw/<fw_id>/api/sessions/<path:subpath>", {"GET", "POST"}),
    ("/fw/<fw_id>/api/pfctl/<path:subpath>", {"GET", "POST"}),
    ("/fw/<fw_id>/api/sounds/triggers", {"GET"}),
    ("/fw/<fw_id>/api/notifications", {"GET"}),
    ("/fw/<fw_id>/api/baseline/download/<baseline_id>", {"GET"}),
]


# ---------------------------------------------------------------------------
# Build a lookup of the app's actual URL map for fast checking
# ---------------------------------------------------------------------------

def _build_url_map():
    """Return dict mapping rule string -> set of methods (excluding HEAD/OPTIONS)."""
    url_map = {}
    for rule in app.url_map.iter_rules():
        methods = rule.methods - {"HEAD", "OPTIONS"}
        url_map[rule.rule] = methods
    return url_map


# ---------------------------------------------------------------------------
# Feature: backend-concurrency-scaling, Property 14: URL path preservation
# after refactoring
# ---------------------------------------------------------------------------

# **Validates: Requirements 6.3**

@given(
    idx=st.integers(min_value=0, max_value=len(KNOWN_ROUTES) - 1),
)
@settings(max_examples=100)
def test_url_path_preservation_after_refactoring(idx):
    """All pre-refactoring URL paths and methods remain registered and routable."""
    url_map = _build_url_map()
    path, expected_methods = KNOWN_ROUTES[idx]

    assert path in url_map, (
        f"Route {path!r} is not registered in the Flask app URL map. "
        f"Registered routes: {sorted(url_map.keys())}"
    )

    registered_methods = url_map[path]
    missing = expected_methods - registered_methods
    assert not missing, (
        f"Route {path!r} is missing methods {missing}. "
        f"Registered: {registered_methods}, expected: {expected_methods}"
    )
