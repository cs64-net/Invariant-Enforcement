# Implementation Plan: User Authentication

## Overview

Replace HTTP Basic Auth with session-based multi-user authentication. Implementation proceeds bottom-up: UserStore core class first, then auth decorators, then blueprints (auth, user management), then template updates, then migration logic. Each layer is tested before building the next.

## Tasks

- [x] 1. Implement UserStore core class
  - [x] 1.1 Create `dcm_pfsense_apt_manager/core/user_store.py` with the `UserStore` class
    - Constructor accepts `store_path` string, calls `_load()` on init
    - `_load()`: read JSON file, validate structure, fall back to default admin on corruption
    - `_save()`: write JSON to disk, set file permissions to `0o600`
    - `validate_password(password)`: static method, returns True if `len(password) >= 10`
    - `get_user(username)`: return user dict or None
    - `list_users()`: return list of user dicts without `password_hash` field
    - `create_user(username, password, role)`: validate password, hash with `generate_password_hash('pbkdf2:sha256')`, set `must_change_password=True`, `created_at` to now, `last_login` to None. Raise `ValueError` if username exists or password invalid.
    - `update_user(username, role, password, must_change_password)`: update specified fields. Validate password if provided. Raise `ValueError` on invalid password.
    - `delete_user(username)`: raise `ValueError` if last admin. Remove user and save.
    - `verify_password(username, password)`: return user dict if valid, None otherwise.
    - `update_last_login(username)`: set `last_login` to current ISO timestamp.
    - Default admin creation: username="admin", password="admin" (hashed), role="admin", must_change_password=True
    - _Requirements: 1.7, 4.1, 4.2, 4.3, 6.1, 6.4, 6.5, 9.1, 9.2, 9.3, 9.4_

  - [x] 1.2 Write property test: Password policy enforcement (Property 5)
    - `# Feature: user-authentication, Property 5: Password policy enforcement`
    - Use Hypothesis to generate random strings. Assert strings with `len < 10` are rejected by `validate_password`, strings with `len >= 10` are accepted.
    - Also test that `create_user` and `update_user` reject short passwords.
    - **Validates: Requirements 4.1**

  - [x] 1.3 Write property test: Password hashing invariant (Property 6)
    - `# Feature: user-authentication, Property 6: Password hashing invariant`
    - Use Hypothesis to generate random valid passwords (>= 10 chars). Create a user, then assert the stored `password_hash` starts with `pbkdf2:sha256` and `check_password_hash(hash, original)` returns True.
    - **Validates: Requirements 4.2, 4.3, 9.1**

  - [x] 1.4 Write property test: User record schema invariant (Property 8)
    - `# Feature: user-authentication, Property 8: User record schema invariant`
    - Use Hypothesis to generate random usernames, passwords (>= 10 chars), and roles. Create users, then assert every record contains all required fields: `username`, `password_hash`, `role`, `must_change_password`, `created_at`, `last_login`.
    - **Validates: Requirements 9.4, 6.4**

  - [x] 1.5 Write property test: User store file permissions (Property 9)
    - `# Feature: user-authentication, Property 9: User store file permissions`
    - Use Hypothesis to generate random user creation sequences. After each `_save()`, assert the file permissions are `0o600`.
    - **Validates: Requirements 9.2**

  - [x] 1.6 Write property test: Corrupted store fallback (Property 10)
    - `# Feature: user-authentication, Property 10: Corrupted store fallback`
    - Use Hypothesis to generate random byte strings as corrupted file content. Write to the store path, then instantiate UserStore. Assert it falls back to default admin with `must_change_password=True` and password verifying against "admin".
    - **Validates: Requirements 9.3**

  - [x] 1.7 Write property test: Last admin deletion prevention (Property 14)
    - `# Feature: user-authentication, Property 14: Last admin deletion prevention`
    - Create a UserStore with exactly one admin user (random username). Assert `delete_user` raises `ValueError` and the user remains in the store.
    - **Validates: Requirements 7.6**

  - [x] 1.8 Write property test: Password change round-trip (Property 15)
    - `# Feature: user-authentication, Property 15: Password change round-trip`
    - Use Hypothesis to generate random valid passwords. Create a user with `must_change_password=True`, then update with a new password. Assert `verify_password` works with the new password and `must_change_password` is `False`.
    - **Validates: Requirements 5.3**

  - [x] 1.9 Write property test: User listing completeness (Property 17)
    - `# Feature: user-authentication, Property 17: User listing completeness`
    - Use Hypothesis to generate random sets of users. Create them all, then call `list_users()`. Assert the returned list contains all usernames, has `role`, `created_at`, `last_login` fields, and does NOT contain `password_hash`.
    - **Validates: Requirements 7.2**

  - [x] 1.10 Write property test: New user creation sets must_change_password (Property 13)
    - `# Feature: user-authentication, Property 13: New user creation sets must_change_password`
    - Use Hypothesis to generate random valid usernames and passwords. Create users via `create_user`. Assert every new user has `must_change_password=True`.
    - **Validates: Requirements 7.4**

- [x] 2. Checkpoint — Ensure UserStore tests pass
  - Run `python -m pytest tests/test_user_store.py -x -q` and verify all property and unit tests pass.

- [x] 3. Implement auth helpers and migration logic
  - [x] 3.1 Create `dcm_pfsense_apt_manager/web/auth_helpers.py`
    - `login_required(f)`: decorator that checks `session.get('user_id')`, redirects to `/auth/login` if missing
    - `role_required(role)`: decorator that checks `session.get('role')`, returns 403 JSON if insufficient
    - `get_current_user()`: returns dict with `username` and `role` from session, or None
    - `log_auth_event(event_type, username, details)`: appends NDJSON entry to `config/auth_events.log` with timestamp, event_type, username, source_ip (from `request.remote_addr`), details, severity
    - _Requirements: 1.1, 6.2, 7.7, 8.1–8.5_

  - [x] 3.2 Create migration function in `dcm_pfsense_apt_manager/core/user_store.py`
    - `migrate_from_basic_auth(old_creds_path, user_store)`: read `web_credentials.json`, create admin user with existing hash, set `must_change_password=False`. On corruption, fall back to default admin.
    - _Requirements: 10.1, 10.2, 10.3_

  - [x] 3.3 Write property test: Migration preserves credentials (Property 11)
    - `# Feature: user-authentication, Property 11: Migration preserves credentials`
    - Use Hypothesis to generate random usernames and password hashes. Write valid `web_credentials.json`, run migration, assert the new UserStore contains the user as admin with `must_change_password=False` and the same password_hash.
    - **Validates: Requirements 10.1, 10.2**

  - [x] 3.4 Write property test: Corrupted migration fallback (Property 12)
    - `# Feature: user-authentication, Property 12: Corrupted migration fallback`
    - Use Hypothesis to generate random corrupted JSON content. Write to `web_credentials.json`, run migration, assert fallback to default admin/admin with `must_change_password=True`.
    - **Validates: Requirements 10.3**

  - [x] 3.5 Write property test: Activity logging for auth events (Property 16)
    - `# Feature: user-authentication, Property 16: Activity logging for auth events`
    - Use Hypothesis to generate random event types, usernames, and details. Call `log_auth_event`, then read the log file and assert each entry contains `event_type`, `username`, `timestamp`, and the provided details.
    - **Validates: Requirements 8.1, 8.2, 8.3, 8.4, 8.5**

- [x] 4. Checkpoint — Ensure auth helpers and migration tests pass
  - Run `python -m pytest tests/test_user_store.py tests/test_auth_properties.py -x -q` and verify all tests pass.

- [x] 5. Implement Auth Blueprint
  - [x] 5.1 Create `dcm_pfsense_apt_manager/web/auth_routes.py`
    - `auth_bp = Blueprint('auth', __name__, url_prefix='/auth')`
    - `GET /auth/login`: render `login.html` template (public, no auth required)
    - `POST /auth/login`: verify credentials via UserStore, create session (user_id, username, role, must_change_password), update last_login, log `user_login` event, return JSON `{success, redirect}`. On failure, log `user_login_failed`, return JSON `{success: false, message: "Invalid credentials"}`.
    - `GET /auth/logout`: clear session, log `user_logout` event, redirect to `/auth/login`
    - `POST /auth/change-password`: require login, validate new password, update in UserStore, clear `must_change_password` in session and store, log `user_password_change` event, return JSON.
    - _Requirements: 1.1–1.4, 2.6, 5.1, 5.3, 8.1–8.4_

  - [x] 5.2 Register auth blueprint and initialize UserStore in `app.py`
    - Import and register `auth_bp`
    - Replace `HTTPBasicAuth` setup with UserStore initialization
    - Add startup logic: check for `users.json`, else migrate from `web_credentials.json`, else create default admin
    - Generate and persist `session_secret.key` if not exists, set as `app.secret_key`
    - Add `context_processor` to inject `current_user` into all templates
    - _Requirements: 1.5, 1.7, 10.1–10.4_

  - [x] 5.3 Write property test: Login session round-trip (Property 2)
    - `# Feature: user-authentication, Property 2: Login session round-trip`
    - Use Hypothesis to generate random valid credentials. Create users in UserStore, POST to login, assert session contains correct username, role, and must_change_password.
    - **Validates: Requirements 1.2, 5.1**

  - [x] 5.4 Write property test: Generic error on invalid credentials (Property 3)
    - `# Feature: user-authentication, Property 3: Generic error on invalid credentials`
    - Use Hypothesis to generate random invalid credential pairs (wrong username, wrong password, both wrong). Assert the error message is always the same generic string.
    - **Validates: Requirements 1.3**

  - [x] 5.5 Write property test: Logout destroys session (Property 4)
    - `# Feature: user-authentication, Property 4: Logout destroys session`
    - Use Hypothesis to generate random users. Log in, then log out, then attempt to access a protected route. Assert redirect to login.
    - **Validates: Requirements 1.4**

  - [x] 5.6 Write unit tests for auth routes
    - Test login page renders without auth (200 status)
    - Test login page contains brand title and logo reference
    - Test successful login redirects to dashboard
    - Test failed login returns generic error
    - Test logout clears session
    - Test change-password with valid password succeeds
    - Test change-password with short password returns 400
    - Test session cookie attributes (HttpOnly, SameSite)
    - _Requirements: 1.1–1.6, 2.2, 2.3, 2.6_

- [x] 6. Checkpoint — Ensure auth route tests pass
  - Run `python -m pytest tests/test_auth_routes.py -x -q` and verify all tests pass.

- [x] 7. Implement User Management Blueprint
  - [x] 7.1 Create `dcm_pfsense_apt_manager/web/user_mgmt_routes.py`
    - `user_mgmt_bp = Blueprint('user_mgmt', __name__, url_prefix='/users')`
    - `before_request`: require admin role (return 403 for read_only)
    - `GET /users/`: return JSON list of all users (no password hashes)
    - `POST /users/`: create new user, log `user_management` event, return JSON
    - `PUT /users/<username>`: update user role/password, log `user_management` event, return JSON
    - `DELETE /users/<username>`: delete user (prevent last admin deletion), log `user_management` event, return JSON
    - _Requirements: 7.2–7.8, 8.5_

  - [x] 7.2 Register user management blueprint in `app.py`
    - Import and register `user_mgmt_bp`
    - _Requirements: 7.1_

  - [x] 7.3 Write property test: Read-only role enforcement (Property 7)
    - `# Feature: user-authentication, Property 7: Read-only role enforcement`
    - Use Hypothesis to generate random read_only users. Attempt POST/PUT/DELETE to user management and other state-changing endpoints. Assert all return 403.
    - **Validates: Requirements 6.2, 7.7**

  - [x] 7.4 Write unit tests for user management routes
    - Test list users returns all users without password hashes
    - Test create user with valid data succeeds
    - Test create user with duplicate username returns 409
    - Test create user with short password returns 400
    - Test delete user succeeds
    - Test delete last admin returns 400
    - Test update user role succeeds
    - Test update user password succeeds
    - Test read_only user gets 403 on all endpoints
    - _Requirements: 7.2–7.8_

- [x] 8. Checkpoint — Ensure user management tests pass
  - Run `python -m pytest tests/test_user_mgmt_routes.py -x -q` and verify all tests pass.

- [x] 9. Update templates
  - [x] 9.1 Replace `base.html` with new-design base template content
    - Copy styling and structure from `new-design/base.html`
    - Add logout link in navbar: `<a href="{{ url_for('auth.logout') }}">`
    - Add current username display: `{{ session.get('username', '') }}`
    - Preserve Jinja2 blocks: `title`, `extra_head`, `navbar`, `content`, `extra_scripts`
    - Include `must_change_password` modal (from new-design/base.html) — rendered BEFORE welcome banner
    - Conditionally hide action buttons for read_only role using `{% if session.get('role') != 'read_only' %}`
    - _Requirements: 3.1–3.5, 5.2, 5.4, 6.3_

  - [x] 9.2 Update `base_central.html` with auth UI elements
    - Add logout link and username display to navbar
    - Add "Users" tab between Settings and Guide (visible only to admin role)
    - Update branding to match new-design style
    - Include `must_change_password` modal
    - _Requirements: 3.3, 3.4, 7.1_

  - [x] 9.3 Create `login.html` template
    - Adapt from `new-design/login.html`
    - Update form action to `{{ url_for('auth.login') }}`
    - Update logo src to use `/assets/logo.svg`
    - Ensure it extends `base.html` and overrides navbar block to empty
    - _Requirements: 2.1–2.6_

  - [x] 9.4 Create `central_users.html` template for user management page
    - Extend `base_central.html`
    - Display user table with columns: username, role, created date, last login
    - Add User form (username, password, role select)
    - Edit user modal (change role, reset password)
    - Delete confirmation dialog
    - JavaScript for AJAX CRUD operations against `/users/` endpoints
    - _Requirements: 7.1–7.3, 7.5, 7.8_

  - [x] 9.5 Add user management page route in `app.py`
    - Add route for `/users-page` that renders `central_users.html` (admin only)
    - _Requirements: 7.1_

- [x] 10. Update existing blueprints to use session auth
  - [x] 10.1 Remove HTTP Basic Auth from all existing blueprints
    - Remove `flask_httpauth` import and `HTTPBasicAuth` instance from `app.py`
    - Remove `@auth.login_required` decorators from all routes in `app.py`
    - Remove `before_request` Basic Auth checks from `activity_log_routes.py`, `task_routes.py`, `fw_routes.py`, and other blueprints
    - Replace with `@login_required` decorator from `auth_helpers.py`
    - Add `@role_required('admin')` to state-changing endpoints
    - _Requirements: 10.4, 6.2_

  - [x] 10.2 Write property test: Unauthenticated redirect (Property 1)
    - `# Feature: user-authentication, Property 1: Unauthenticated redirect`
    - Use a list of known protected route paths. For each, make a request without a session and assert a redirect to the login page.
    - **Validates: Requirements 1.1**

  - [x] 10.3 Write unit tests for blueprint auth migration
    - Test that previously Basic Auth-protected routes now require session auth
    - Test that read_only users can access GET endpoints but not POST/PUT/DELETE
    - Test that the health check endpoint remains public (no auth required)
    - _Requirements: 1.1, 6.2, 10.4_

- [x] 11. Checkpoint — Ensure all tests pass
  - Run `python -m pytest tests/ -x -q` and verify all tests pass. Ask the user if questions arise.

- [x] 12. Copy static assets
  - [x] 12.1 Copy logo files from new-design to assets directory
    - Copy `new-design/logo.svg` and `new-design/logo.png` to `dcm_pfsense_apt_manager/web/assets/`
    - Ensure `/assets/logo.svg` and `/assets/logo.png` routes serve correctly
    - _Requirements: 2.2, 3.2_

- [x] 13. Final checkpoint — Full test suite
  - Run `python -m pytest tests/ -x -q` and verify all tests pass. Ask the user if questions arise.

## Notes

- Property tests use Hypothesis with `max_examples=100` (configured in `conftest.py`)
- All property tests reference their design document property number in a comment tag
- The UserStore is tested independently of Flask context; route tests use the Flask test client
- Migration logic is tested with generated `web_credentials.json` files in temp directories
- Test command: `python -m pytest tests/ -x -q`
