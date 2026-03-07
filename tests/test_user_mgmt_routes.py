"""Property-based and unit tests for the user management routes blueprint.

Tests are tagged with their corresponding design-document property number.
Hypothesis default profile (max_examples=100) is loaded via conftest.py.
"""

import os

import pytest
from flask import Flask, session
from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st

from dcm_pfsense_apt_manager.core.user_store import UserStore
from dcm_pfsense_apt_manager.web.auth_routes import auth_bp
from dcm_pfsense_apt_manager.web.user_mgmt_routes import user_mgmt_bp


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Alphanumeric usernames, excluding "admin" to avoid collision with the
# default admin account created by UserStore on init.
_usernames_st = (
    st.text(
        alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
        min_size=1,
        max_size=20,
    )
    .filter(lambda s: s != "admin")
)

# Valid passwords: printable ASCII, >= 10 chars
_passwords_st = st.text(
    alphabet=st.characters(
        whitelist_categories=("L", "N", "P", "S"),
        whitelist_characters=" ",
    ),
    min_size=10,
    max_size=40,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def mgmt_app(tmp_path):
    """Create a minimal Flask app with auth and user_mgmt blueprints and a temporary UserStore."""
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.secret_key = "test-secret-key"

    store_path = os.path.join(str(tmp_path), "users.json")
    user_store = UserStore(store_path)
    app.config["user_store"] = user_store

    app.register_blueprint(auth_bp)
    app.register_blueprint(user_mgmt_bp)

    # Provide a simple protected route for testing
    @app.route("/")
    def index():
        return "OK", 200

    return app


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 7: Read-only role enforcement
# **Validates: Requirements 6.2, 7.7**
# ---------------------------------------------------------------------------


@given(username=_usernames_st, password=_passwords_st)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_read_only_role_enforcement(username, password, mgmt_app):
    """For any user with the "read_only" role, all state-changing HTTP methods
    (POST, PUT, DELETE) to protected endpoints (including user management
    routes) SHALL return a 403 Forbidden response.

    **Validates: Requirements 6.2, 7.7**
    """
    user_store = mgmt_app.config["user_store"]

    # Create a read_only user
    user_store.create_user(username, password, role="read_only")

    with mgmt_app.test_client() as client:
        # Log in as the read_only user
        resp = client.post(
            "/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True

        # Verify session has read_only role
        with client.session_transaction() as sess:
            assert sess["role"] == "read_only"

        # Attempt POST /users/ — should be 403
        resp = client.post(
            "/users/",
            json={"username": "newuser", "password": "longpassword1", "role": "admin"},
        )
        assert resp.status_code == 403

        # Attempt PUT /users/someuser — should be 403
        resp = client.put(
            "/users/someuser",
            json={"role": "admin"},
        )
        assert resp.status_code == 403

        # Attempt DELETE /users/someuser — should be 403
        resp = client.delete("/users/someuser")
        assert resp.status_code == 403

    # Clean up the user so the next iteration starts fresh
    try:
        user_store.delete_user(username)
    except ValueError:
        pass


# ---------------------------------------------------------------------------
# Unit tests for user management routes
# Requirements: 7.2–7.8
# ---------------------------------------------------------------------------


def _login_admin(client):
    """Helper: log in as the default admin/admin user and return the response."""
    return client.post(
        "/auth/login",
        json={"username": "admin", "password": "admin"},
    )


class TestUserMgmtRoutes:
    """Unit tests for the /users/ management endpoints."""

    def test_list_users_returns_all_without_password_hashes(self, mgmt_app):
        """GET /users/ returns all users and never includes password_hash."""
        with mgmt_app.test_client() as client:
            _login_admin(client)
            resp = client.get("/users/")
            assert resp.status_code == 200
            data = resp.get_json()
            assert "users" in data
            assert len(data["users"]) >= 1  # at least the default admin
            for user in data["users"]:
                assert "username" in user
                assert "role" in user
                assert "created_at" in user
                assert "last_login" in user
                assert "password_hash" not in user

    def test_create_user_with_valid_data_succeeds(self, mgmt_app):
        """POST /users/ with valid data returns 201 and creates the user."""
        with mgmt_app.test_client() as client:
            _login_admin(client)
            resp = client.post(
                "/users/",
                json={
                    "username": "newuser",
                    "password": "validpass10",
                    "role": "admin",
                },
            )
            assert resp.status_code == 201
            data = resp.get_json()
            assert data["success"] is True
            assert data["username"] == "newuser"

    def test_create_user_duplicate_username_returns_409(self, mgmt_app):
        """POST /users/ with an existing username returns 409."""
        with mgmt_app.test_client() as client:
            _login_admin(client)
            # "admin" already exists from the default store
            resp = client.post(
                "/users/",
                json={
                    "username": "admin",
                    "password": "validpass10",
                    "role": "admin",
                },
            )
            assert resp.status_code == 409
            data = resp.get_json()
            assert "error" in data

    def test_create_user_short_password_returns_400(self, mgmt_app):
        """POST /users/ with a password shorter than 10 chars returns 400."""
        with mgmt_app.test_client() as client:
            _login_admin(client)
            resp = client.post(
                "/users/",
                json={
                    "username": "shortpw",
                    "password": "short",
                    "role": "admin",
                },
            )
            assert resp.status_code == 400
            data = resp.get_json()
            assert "error" in data

    def test_delete_user_succeeds(self, mgmt_app):
        """DELETE /users/<username> removes the user and returns success."""
        user_store = mgmt_app.config["user_store"]
        user_store.create_user("todelete", "longpassword1", role="read_only")

        with mgmt_app.test_client() as client:
            _login_admin(client)
            resp = client.delete("/users/todelete")
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["success"] is True
            # Confirm user is gone
            assert user_store.get_user("todelete") is None

    def test_delete_last_admin_returns_400(self, mgmt_app):
        """DELETE /users/admin when admin is the only admin returns 400."""
        with mgmt_app.test_client() as client:
            _login_admin(client)
            resp = client.delete("/users/admin")
            assert resp.status_code == 400
            data = resp.get_json()
            assert "error" in data

    def test_update_user_role_succeeds(self, mgmt_app):
        """PUT /users/<username> can change a user's role."""
        user_store = mgmt_app.config["user_store"]
        user_store.create_user("roleuser", "longpassword1", role="read_only")

        with mgmt_app.test_client() as client:
            _login_admin(client)
            resp = client.put(
                "/users/roleuser",
                json={"role": "admin"},
            )
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["success"] is True
            # Verify the role was updated
            assert user_store.get_user("roleuser")["role"] == "admin"

    def test_update_user_password_succeeds(self, mgmt_app):
        """PUT /users/<username> can reset a user's password."""
        user_store = mgmt_app.config["user_store"]
        user_store.create_user("pwuser", "longpassword1", role="admin")

        with mgmt_app.test_client() as client:
            _login_admin(client)
            resp = client.put(
                "/users/pwuser",
                json={"password": "newlongpassword"},
            )
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["success"] is True
            # Verify the new password works
            assert user_store.verify_password("pwuser", "newlongpassword") is not None

    def test_read_only_user_gets_403_on_all_endpoints(self, mgmt_app):
        """A read_only user receives 403 on GET, POST, PUT, and DELETE."""
        user_store = mgmt_app.config["user_store"]
        user_store.create_user("viewer", "longpassword1", role="read_only")

        with mgmt_app.test_client() as client:
            # Log in as the read_only user
            resp = client.post(
                "/auth/login",
                json={"username": "viewer", "password": "longpassword1"},
            )
            assert resp.status_code == 200

            # All user management endpoints should return 403
            assert client.get("/users/").status_code == 403
            assert client.post(
                "/users/",
                json={"username": "x", "password": "longpassword1", "role": "admin"},
            ).status_code == 403
            assert client.put(
                "/users/admin",
                json={"role": "read_only"},
            ).status_code == 403
            assert client.delete("/users/admin").status_code == 403
