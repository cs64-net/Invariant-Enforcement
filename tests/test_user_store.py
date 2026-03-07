"""Property-based tests for the UserStore class.

Tests are tagged with their corresponding design-document property number.
Hypothesis default profile (max_examples=100) is loaded via conftest.py.
"""

import os

import pytest
from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st

from werkzeug.security import check_password_hash

from dcm_pfsense_apt_manager.core.user_store import UserStore


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 5: Password policy enforcement
# **Validates: Requirements 4.1**
# ---------------------------------------------------------------------------


@given(password=st.text(min_size=0, max_size=9))
@settings(max_examples=100)
def test_short_passwords_rejected(password):
    """Strings shorter than 10 characters must be rejected by validate_password."""
    assert UserStore.validate_password(password) is False


@given(password=st.text(min_size=10, max_size=200))
@settings(max_examples=100)
def test_long_passwords_accepted(password):
    """Strings of 10 or more characters must be accepted by validate_password."""
    assert UserStore.validate_password(password) is True


@given(password=st.text(min_size=1, max_size=9))
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_create_user_rejects_short_password(password, tmp_path):
    """create_user must raise ValueError for passwords shorter than 10 chars."""
    store_path = os.path.join(str(tmp_path), "users.json")
    store = UserStore(store_path)
    with pytest.raises(ValueError, match="at least 10 characters"):
        store.create_user("testuser", password, "admin")


@given(password=st.text(min_size=1, max_size=9))
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_update_user_rejects_short_password(password, tmp_path):
    """update_user must raise ValueError for passwords shorter than 10 chars."""
    store_path = os.path.join(str(tmp_path), "users.json")
    store = UserStore(store_path)
    # The default admin user exists after init
    with pytest.raises(ValueError, match="at least 10 characters"):
        store.update_user("admin", password=password)


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 6: Password hashing invariant
# **Validates: Requirements 4.2, 4.3, 9.1**
# ---------------------------------------------------------------------------

# Strategy: valid alphanumeric usernames that won't collide with "admin"
_valid_usernames = (
    st.text(
        alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd")),
        min_size=1,
        max_size=30,
    )
    .filter(lambda u: u.lower() != "admin")
)

_valid_passwords = st.text(
    alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x7E),
    min_size=10,
    max_size=72,
)


@given(username=_valid_usernames, password=_valid_passwords)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_password_hashing_invariant(username, password, tmp_path):
    """Created users must have a pbkdf2:sha256 hash that verifies against the original password."""
    import uuid

    # Use a unique store file per example to avoid username collisions across runs
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    record = store.create_user(username, password, "admin")

    # Hash must use the expected algorithm prefix
    assert record["password_hash"].startswith("pbkdf2:sha256"), (
        f"Expected pbkdf2:sha256 prefix, got: {record['password_hash'][:30]}"
    )

    # Hash must verify against the original plaintext password
    assert check_password_hash(record["password_hash"], password), (
        "check_password_hash failed for the original password"
    )


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 8: User record schema invariant
# **Validates: Requirements 9.4, 6.4**
# ---------------------------------------------------------------------------

_REQUIRED_RECORD_FIELDS = {
    "username",
    "password_hash",
    "role",
    "must_change_password",
    "created_at",
    "last_login",
}


@given(
    username=_valid_usernames,
    password=_valid_passwords,
    role=st.sampled_from(["admin", "read_only"]),
)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_user_record_schema_invariant(username, password, role, tmp_path):
    """Every created user record must contain all required fields."""
    import uuid

    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    record = store.create_user(username, password, role)

    # The returned record must have every required field
    assert _REQUIRED_RECORD_FIELDS.issubset(record.keys()), (
        f"Missing fields: {_REQUIRED_RECORD_FIELDS - record.keys()}"
    )

    # Also verify via get_user (round-trip through the store)
    stored = store.get_user(username)
    assert stored is not None, f"User '{username}' not found after creation"
    assert _REQUIRED_RECORD_FIELDS.issubset(stored.keys()), (
        f"Stored record missing fields: {_REQUIRED_RECORD_FIELDS - stored.keys()}"
    )


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 9: User store file permissions
# **Validates: Requirements 9.2**
# ---------------------------------------------------------------------------

import stat
import uuid


@given(
    usernames=st.lists(
        _valid_usernames,
        min_size=1,
        max_size=5,
        unique=True,
    ).filter(lambda names: all(n.lower() != "admin" for n in names)),
    passwords=st.lists(
        _valid_passwords,
        min_size=1,
        max_size=5,
    ),
)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_user_store_file_permissions(usernames, passwords, tmp_path):
    """After every _save() triggered by user creation, the store file must have 0o600 permissions."""
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    # The constructor calls _save() for the default admin — check immediately
    file_mode = os.stat(store_path).st_mode & 0o777
    assert file_mode == 0o600, (
        f"Expected 0o600 after init, got {oct(file_mode)}"
    )

    # Create users one by one; each create_user triggers _save()
    pairs = zip(usernames, passwords)
    for uname, pwd in pairs:
        store.create_user(uname, pwd, "admin")
        file_mode = os.stat(store_path).st_mode & 0o777
        assert file_mode == 0o600, (
            f"Expected 0o600 after creating '{uname}', got {oct(file_mode)}"
        )


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 10: Corrupted store fallback
# **Validates: Requirements 9.3**
# ---------------------------------------------------------------------------


@given(corrupted=st.binary(min_size=1, max_size=500))
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_corrupted_store_fallback(corrupted, tmp_path):
    """Loading a corrupted store file must fall back to default admin with must_change_password=True."""
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")

    # Write corrupted bytes to the store path
    with open(store_path, "wb") as f:
        f.write(corrupted)

    # Instantiate UserStore — it should recover gracefully
    store = UserStore(store_path)

    # 1. Default admin must exist
    admin = store.get_user("admin")
    assert admin is not None, "Default admin user must exist after corrupted store load"

    # 2. must_change_password must be True
    assert admin["must_change_password"] is True, (
        f"Expected must_change_password=True, got {admin['must_change_password']}"
    )

    # 3. Password must verify against "admin"
    verified = store.verify_password("admin", "admin")
    assert verified is not None, "verify_password('admin', 'admin') must return a valid record"


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 14: Last admin deletion prevention
# **Validates: Requirements 7.6**
# ---------------------------------------------------------------------------


@given(username=_valid_usernames)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_last_admin_deletion_prevented_default(username, tmp_path):
    """Deleting the sole default admin must raise ValueError and leave the user in the store."""
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    # The store starts with exactly one admin: "admin"
    with pytest.raises(ValueError, match="last admin"):
        store.delete_user("admin")

    # Admin must still exist after the failed deletion
    assert store.get_user("admin") is not None, (
        "Default admin must remain in the store after failed deletion"
    )


@given(username=_valid_usernames, password=_valid_passwords)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_last_admin_deletion_prevented_non_default(username, password, tmp_path):
    """After replacing the default admin with a random admin, deleting the last admin must raise ValueError."""
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    # Add a second admin so we can remove the default one
    store.create_user(username, password, "admin")

    # Remove the default admin — now only the random admin remains
    store.delete_user("admin")

    # Attempting to delete the remaining (last) admin must fail
    with pytest.raises(ValueError, match="last admin"):
        store.delete_user(username)

    # The user must still be in the store
    assert store.get_user(username) is not None, (
        f"User '{username}' must remain in the store after failed deletion"
    )


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 15: Password change round-trip
# **Validates: Requirements 5.3**
# ---------------------------------------------------------------------------


@given(
    original_password=_valid_passwords,
    new_password=_valid_passwords,
)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_password_change_round_trip(original_password, new_password, tmp_path):
    """After changing a user's password, verify_password must work with the new password and must_change_password must be False."""
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    # Create a user — must_change_password defaults to True
    username = f"user_{uuid.uuid4().hex[:8]}"
    record = store.create_user(username, original_password, "admin")
    assert record["must_change_password"] is True

    # Update with a new password and clear must_change_password
    store.update_user(username, password=new_password, must_change_password=False)

    # verify_password must succeed with the new password
    verified = store.verify_password(username, new_password)
    assert verified is not None, "verify_password must return a record for the new password"

    # must_change_password must be cleared
    assert verified["must_change_password"] is False, (
        f"Expected must_change_password=False, got {verified['must_change_password']}"
    )


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 17: User listing completeness
# **Validates: Requirements 7.2**
# ---------------------------------------------------------------------------


@given(
    usernames=st.lists(
        _valid_usernames,
        min_size=1,
        max_size=5,
        unique=True,
    ).filter(lambda names: all(n.lower() != "admin" for n in names)),
    passwords=st.lists(
        _valid_passwords,
        min_size=5,
        max_size=5,
    ),
)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_user_listing_completeness(usernames, passwords, tmp_path):
    """list_users() must return all created users (plus default admin) with role, created_at, last_login but without password_hash."""
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    # Create all generated users
    for uname, pwd in zip(usernames, passwords):
        store.create_user(uname, pwd, "admin")

    listing = store.list_users()
    listed_usernames = {entry["username"] for entry in listing}

    # 1. All created usernames + "admin" must be present
    expected_usernames = set(usernames) | {"admin"}
    assert expected_usernames == listed_usernames, (
        f"Expected {expected_usernames}, got {listed_usernames}"
    )

    # 2. Each entry must have role, created_at, last_login fields
    for entry in listing:
        assert "role" in entry, f"Missing 'role' in entry for {entry.get('username')}"
        assert "created_at" in entry, f"Missing 'created_at' in entry for {entry.get('username')}"
        assert "last_login" in entry, f"Missing 'last_login' in entry for {entry.get('username')}"

    # 3. No entry must contain password_hash
    for entry in listing:
        assert "password_hash" not in entry, (
            f"password_hash must not appear in listing for {entry.get('username')}"
        )


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 13: New user creation sets must_change_password
# **Validates: Requirements 7.4**
# ---------------------------------------------------------------------------


@given(username=_valid_usernames, password=_valid_passwords)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_new_user_creation_sets_must_change_password(username, password, tmp_path):
    """Every user created via create_user must have must_change_password=True."""
    store_path = os.path.join(str(tmp_path), f"users_{uuid.uuid4().hex}.json")
    store = UserStore(store_path)

    record = store.create_user(username, password, "admin")

    # The returned record must have must_change_password set to True
    assert record["must_change_password"] is True, (
        f"Expected must_change_password=True on creation, got {record['must_change_password']}"
    )

    # Also verify via get_user (round-trip through the store)
    stored = store.get_user(username)
    assert stored is not None, f"User '{username}' not found after creation"
    assert stored["must_change_password"] is True, (
        f"Stored record must_change_password should be True, got {stored['must_change_password']}"
    )
