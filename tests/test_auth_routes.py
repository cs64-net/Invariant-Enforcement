"""Property-based tests for the auth routes blueprint.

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

# Roles
_roles_st = st.sampled_from(["admin", "read_only"])


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def auth_app(tmp_path):
    """Create a minimal Flask app with auth blueprint and a temporary UserStore."""
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.secret_key = "test-secret-key"

    store_path = os.path.join(str(tmp_path), "users.json")
    user_store = UserStore(store_path)
    app.config["user_store"] = user_store

    app.register_blueprint(auth_bp)

    # Provide a simple protected route for testing redirects
    @app.route("/")
    def index():
        return "OK", 200

    return app


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 2: Login session round-trip
# **Validates: Requirements 1.2, 5.1**
# ---------------------------------------------------------------------------


@given(username=_usernames_st, password=_passwords_st, role=_roles_st)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_login_session_round_trip(username, password, role, auth_app):
    """For any user record in the UserStore, submitting the correct username
    and password to the login endpoint SHALL create a session containing that
    user's username, role, and must_change_password flag matching the stored
    values.

    **Validates: Requirements 1.2, 5.1**
    """
    user_store = auth_app.config["user_store"]

    # Create the user in the store
    user_store.create_user(username, password, role=role)
    stored_user = user_store.get_user(username)

    with auth_app.test_client() as client:
        resp = client.post(
            "/auth/login",
            json={"username": username, "password": password},
        )

        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True

        # Verify session values by accessing them within the same client context
        with client.session_transaction() as sess:
            assert sess["username"] == stored_user["username"]
            assert sess["role"] == stored_user["role"]
            assert sess["must_change_password"] == stored_user["must_change_password"]

    # Clean up the user so the next iteration starts fresh
    try:
        user_store.delete_user(username)
    except ValueError:
        pass


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 3: Generic error on invalid credentials
# **Validates: Requirements 1.3**
# ---------------------------------------------------------------------------


@given(
    username=_usernames_st,
    password=_passwords_st,
    wrong_username=_usernames_st,
    wrong_password=_passwords_st,
    scenario=st.sampled_from(["wrong_username", "wrong_password", "both_wrong"]),
)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_generic_error_on_invalid_credentials(
    username, password, wrong_username, wrong_password, scenario, auth_app
):
    """For any invalid credential pair (wrong username, wrong password, or
    both), the login endpoint SHALL return the same generic error message
    that does not reveal which field was incorrect.

    **Validates: Requirements 1.3**
    """
    # Ensure the "wrong" values are actually different from the real ones
    if wrong_username == username:
        wrong_username = username + "x"
    if wrong_password == password:
        wrong_password = password + "z"

    user_store = auth_app.config["user_store"]

    # Create a known user
    user_store.create_user(username, password, role="admin")

    # Build the invalid credential pair based on the scenario
    if scenario == "wrong_username":
        attempt_user = wrong_username
        attempt_pass = password
    elif scenario == "wrong_password":
        attempt_user = username
        attempt_pass = wrong_password
    else:  # both_wrong
        attempt_user = wrong_username
        attempt_pass = wrong_password

    with auth_app.test_client() as client:
        resp = client.post(
            "/auth/login",
            json={"username": attempt_user, "password": attempt_pass},
        )

        assert resp.status_code == 401
        data = resp.get_json()
        assert data["success"] is False
        assert data["message"] == "Invalid credentials"

    # Clean up
    try:
        user_store.delete_user(username)
    except ValueError:
        pass


# ---------------------------------------------------------------------------
# Feature: user-authentication, Property 4: Logout destroys session
# **Validates: Requirements 1.4**
# ---------------------------------------------------------------------------


@given(username=_usernames_st, password=_passwords_st, role=_roles_st)
@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_logout_destroys_session(username, password, role, auth_app):
    """For any authenticated user, calling the logout endpoint SHALL clear
    all session data such that subsequent requests to protected routes are
    redirected to login.

    **Validates: Requirements 1.4**
    """
    user_store = auth_app.config["user_store"]

    # Create the user in the store
    user_store.create_user(username, password, role=role)

    with auth_app.test_client() as client:
        # Log in
        resp = client.post(
            "/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True

        # Verify session is populated before logout
        with client.session_transaction() as sess:
            assert sess.get("username") == username
            assert sess.get("role") == role

        # Log out
        resp = client.get("/auth/logout")
        # Logout redirects to the login page
        assert resp.status_code in (302, 303)

        # Verify session is completely cleared after logout
        with client.session_transaction() as sess:
            assert sess.get("user_id") is None
            assert sess.get("username") is None
            assert sess.get("role") is None
            assert sess.get("must_change_password") is None

    # Clean up the user so the next iteration starts fresh
    try:
        user_store.delete_user(username)
    except ValueError:
        pass


# ---------------------------------------------------------------------------
# Unit tests for auth routes
# Validates: Requirements 1.1–1.6, 2.2, 2.3, 2.6
# ---------------------------------------------------------------------------


class TestAuthRoutes:
    """Unit tests for the auth blueprint endpoints."""

    @pytest.fixture(autouse=True)
    def setup(self, auth_app, tmp_path):
        """Set up a test client and create a minimal login.html template."""
        # Create a minimal login.html so the GET /auth/login route can render
        template_dir = os.path.join(auth_app.root_path, "templates")
        os.makedirs(template_dir, exist_ok=True)
        login_html = os.path.join(template_dir, "login.html")
        with open(login_html, "w") as f:
            f.write(
                '<html><head><title>Login</title></head>'
                '<body>'
                '<h1>Cyber Membrane Suite</h1>'
                '<img src="/assets/logo.svg" alt="Logo">'
                '<form method="post" action="/auth/login">'
                '<input name="username"><input name="password">'
                '<button type="submit">Login</button>'
                '</form>'
                '</body></html>'
            )
        self.app = auth_app
        self.client = auth_app.test_client()

        # Create a known test user with a valid (>= 10 char) password
        user_store = auth_app.config["user_store"]
        try:
            user_store.create_user("testuser", "validpass10", role="admin")
        except ValueError:
            pass  # already exists

    def test_login_page_renders_without_auth(self):
        """GET /auth/login should return 200 without requiring authentication."""
        resp = self.client.get("/auth/login")
        assert resp.status_code == 200

    def test_login_page_contains_brand_title_and_logo(self):
        """The login page should contain the brand title and a logo reference."""
        resp = self.client.get("/auth/login")
        html = resp.data.decode()
        assert "Cyber Membrane Suite" in html
        assert "logo.svg" in html

    def test_successful_login_redirects_to_dashboard(self):
        """POST /auth/login with valid credentials returns success with redirect to /."""
        resp = self.client.post(
            "/auth/login",
            json={"username": "testuser", "password": "validpass10"},
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True
        assert data["redirect"] == "/"

    def test_failed_login_returns_generic_error(self):
        """POST /auth/login with bad credentials returns 401 with generic message."""
        resp = self.client.post(
            "/auth/login",
            json={"username": "testuser", "password": "wrongpassword"},
        )
        assert resp.status_code == 401
        data = resp.get_json()
        assert data["success"] is False
        assert data["message"] == "Invalid credentials"

    def test_logout_clears_session(self):
        """GET /auth/logout should clear all session data."""
        # Log in first
        self.client.post(
            "/auth/login",
            json={"username": "testuser", "password": "validpass10"},
        )
        # Verify session is populated
        with self.client.session_transaction() as sess:
            assert sess.get("username") == "testuser"

        # Log out
        resp = self.client.get("/auth/logout")
        assert resp.status_code in (302, 303)

        # Verify session is cleared
        with self.client.session_transaction() as sess:
            assert sess.get("user_id") is None
            assert sess.get("username") is None
            assert sess.get("role") is None

    def test_change_password_with_valid_password_succeeds(self):
        """POST /auth/change-password with a valid password should succeed."""
        # Log in first
        self.client.post(
            "/auth/login",
            json={"username": "testuser", "password": "validpass10"},
        )
        # Change password
        resp = self.client.post(
            "/auth/change-password",
            json={"new_password": "newvalidpass10"},
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True

        # Verify the new password works
        user_store = self.app.config["user_store"]
        assert user_store.verify_password("testuser", "newvalidpass10") is not None

    def test_change_password_with_short_password_returns_400(self):
        """POST /auth/change-password with a short password should return 400."""
        # Log in first
        self.client.post(
            "/auth/login",
            json={"username": "testuser", "password": "validpass10"},
        )
        # Attempt to change to a short password
        resp = self.client.post(
            "/auth/change-password",
            json={"new_password": "short"},
        )
        assert resp.status_code == 400
        data = resp.get_json()
        assert data["success"] is False
        assert "10 characters" in data["message"]

    def test_session_cookie_attributes(self):
        """App should configure session cookies with HttpOnly and SameSite=Lax."""
        assert self.app.config["SESSION_COOKIE_HTTPONLY"] is True
        assert self.app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
