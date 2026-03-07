"""Cross-cutting property tests for the user-authentication feature.

This module contains property-based tests that span multiple components
(migration, activity logging, etc.).
"""

import json
import os

import pytest
from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st
from werkzeug.security import generate_password_hash

from dcm_pfsense_apt_manager.core.user_store import UserStore, migrate_from_basic_auth


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Non-empty alphanumeric usernames, excluding "admin" to avoid collision
# with the default admin account created by UserStore on init.
usernames_st = (
    st.text(
        alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
        min_size=1,
        max_size=20,
    )
    .filter(lambda s: s != "admin")
)

# Valid passwords (>= 10 chars) used to produce realistic hashes
passwords_st = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "S")),
    min_size=10,
    max_size=40,
)


# ---------------------------------------------------------------------------
# Property 11 – Migration preserves credentials
# ---------------------------------------------------------------------------

# Feature: user-authentication, Property 11: Migration preserves credentials
@given(username=usernames_st, password=passwords_st)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_migration_preserves_credentials(username, password, tmp_path):
    """For any valid web_credentials.json, migration SHALL create an admin
    user in the new UserStore with the same username and password_hash,
    and must_change_password set to False.

    **Validates: Requirements 10.1, 10.2**
    """
    # Generate a realistic password hash from the random password
    password_hash = generate_password_hash(password, method="pbkdf2:sha256")

    # Write a valid web_credentials.json
    old_creds_path = str(tmp_path / "web_credentials.json")
    with open(old_creds_path, "w") as f:
        json.dump({"username": username, "password_hash": password_hash}, f)

    # Create a fresh UserStore (will bootstrap with default admin)
    store_path = str(tmp_path / "users.json")
    store = UserStore(store_path)

    # Run migration
    migrate_from_basic_auth(old_creds_path, store)

    # Assert the migrated user exists and has the correct properties
    user = store.get_user(username)
    assert user is not None, f"User '{username}' not found after migration"
    assert user["role"] == "admin"
    assert user["must_change_password"] is False
    assert user["password_hash"] == password_hash


# ---------------------------------------------------------------------------
# Property 12 – Corrupted migration fallback
# ---------------------------------------------------------------------------

# Feature: user-authentication, Property 12: Corrupted migration fallback
@given(corrupted_content=st.binary(min_size=1, max_size=500))
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_corrupted_migration_fallback(corrupted_content, tmp_path):
    """For any corrupted or unreadable web_credentials.json file, migration
    SHALL fall back to creating the default admin/admin account with
    must_change_password=True.

    **Validates: Requirements 10.3**
    """
    # Write corrupted content to web_credentials.json
    old_creds_path = str(tmp_path / "web_credentials.json")
    with open(old_creds_path, "wb") as f:
        f.write(corrupted_content)

    # Create a fresh UserStore
    store_path = str(tmp_path / "users.json")
    store = UserStore(store_path)

    # Run migration with corrupted file
    migrate_from_basic_auth(old_creds_path, store)

    # Assert fallback: default admin still exists
    admin = store.get_user("admin")
    assert admin is not None, "Default admin user must exist after corrupted migration"

    # Assert admin has must_change_password=True
    assert admin["must_change_password"] is True, (
        "Default admin must have must_change_password=True after corrupted migration"
    )

    # Assert verify_password("admin", "admin") returns a valid record
    verified = store.verify_password("admin", "admin")
    assert verified is not None, (
        "Default admin must be verifiable with password 'admin' after corrupted migration"
    )


# ---------------------------------------------------------------------------
# Property 16 – Activity logging for auth events
# ---------------------------------------------------------------------------

from flask import Flask
from dcm_pfsense_apt_manager.web.auth_helpers import log_auth_event

# Feature: user-authentication, Property 16: Activity logging for auth events
@given(
    event_type=st.sampled_from([
        "user_login",
        "user_login_failed",
        "user_logout",
        "user_password_change",
        "user_management",
    ]),
    username=usernames_st,
    details=st.dictionaries(
        st.text(min_size=1, max_size=10),
        st.text(min_size=1, max_size=20),
        max_size=3,
    ),
)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_activity_logging_for_auth_events(event_type, username, details, tmp_path, monkeypatch):
    """For any auth-related action, the activity logger SHALL record an entry
    with the correct event_type, username, timestamp, and relevant details.

    **Validates: Requirements 8.1, 8.2, 8.3, 8.4, 8.5**
    """
    # Change working directory so config/auth_events.log is created in tmp_path
    monkeypatch.chdir(tmp_path)

    app = Flask(__name__)
    app.config["TESTING"] = True

    with app.test_request_context():
        log_auth_event(event_type, username, details)

    log_path = os.path.join(str(tmp_path), "config", "auth_events.log")
    assert os.path.exists(log_path), "auth_events.log must be created"

    with open(log_path, "r") as f:
        lines = f.readlines()

    assert len(lines) >= 1, "At least one log entry must be written"

    entry = json.loads(lines[-1])

    # Assert required fields
    assert entry["event_type"] == event_type
    assert entry["username"] == username
    assert "timestamp" in entry and len(entry["timestamp"]) > 0
    assert entry["details"] == details
