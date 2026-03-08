# Design Document: User Authentication

## Overview

Replace the existing HTTP Basic Auth system with a session-based, multi-user authentication system. The current app uses `flask_httpauth.HTTPBasicAuth` with a single `web_credentials.json` file storing one username/password_hash pair. The new system introduces:

- Flask server-side sessions with secure cookie configuration
- A `UserStore` backed by a JSON file holding multiple user records
- A `login.html` page adapted from `new-design/login.html` with animated auth flow
- Role-based access control (admin / read_only, extensible)
- A User Management page as a new "Users" tab in the central navigation
- First-time password change modal (displayed before the welcome banner)
- Integration with the existing activity log infrastructure for auth event logging
- Migration from the old `web_credentials.json` single-user format

The base template (`base.html`) is replaced with the content from `new-design/base.html`, and `base_central.html` is updated to match. All existing `@auth.login_required` and `before_request` Basic Auth checks across blueprints are replaced with session-based `@login_required` checks.

```mermaid
graph TD
    subgraph Browser
        LP[Login Page] -->|POST /auth/login| AUTH
        PAGES[Protected Pages] -->|session cookie| AUTH
    end

    subgraph Flask Backend
        AUTH[auth_routes.py Blueprint]
        AUTH -->|verify| US[UserStore]
        AUTH -->|create session| SESS[Flask Session]
        AUTH -->|log event| AL[Activity Logger]
        LR[login_required decorator] -->|check session| SESS
        RBAC[role_required decorator] -->|check role| SESS
        UM[user_mgmt_routes.py Blueprint] -->|CRUD| US
        UM -->|log event| AL
    end

    subgraph Data Layer
        US -->|read/write| JSON[users.json]
        AL -->|append| LOG[Activity Log Infrastructure]
    end
```

## Architecture

### Authentication Flow

1. Unauthenticated requests to any protected route are redirected to `/auth/login`
2. The login page renders `login.html` (adapted from `new-design/login.html`) as a standalone page (no auth required)
3. Login form submits via AJAX to `POST /auth/login`, which returns JSON `{success, redirect, message}`
4. On success, a Flask session is created with `user_id`, `username`, `role`, and `must_change_password` fields
5. On failure, a generic error message is returned (no username/password distinction)
6. Logout destroys the session and redirects to login
7. The `login_required` decorator checks for a valid session on every protected route
8. The `role_required('admin')` decorator additionally checks the session role for write operations

### Session Security

- `app.secret_key` is replaced with `os.urandom(32)` generated once and persisted to `config/session_secret.key`
- Session cookies use `HttpOnly=True`, `SameSite=Lax`, and `Secure=True` when behind HTTPS
- Sessions are server-side Flask sessions (default signed cookie store)

### Blueprint Structure

Two new blueprints are added:

- `auth_bp` (`/auth`): login, logout, change-password endpoints
- `user_mgmt_bp` (`/users`): CRUD endpoints for user management (admin-only)

Existing blueprints (`activity_log_bp`, `task_bp`, `fw_bp`, etc.) have their `before_request` Basic Auth checks replaced with session-based auth checks using a shared `login_required` decorator.

### Migration Strategy

On startup, the app checks:
1. If `users.json` exists → load it (new system already initialized)
2. Else if `web_credentials.json` exists → migrate the single user as admin with `must_change_password=False`
3. Else → create default admin/admin with `must_change_password=True`

After migration, the `HTTPBasicAuth` instance and all `@auth.login_required` decorators are removed.

```mermaid
sequenceDiagram
    participant Browser
    participant AuthBP as auth_routes
    participant UserStore
    participant Session
    participant ActivityLog

    Browser->>AuthBP: POST /auth/login {username, password}
    AuthBP->>UserStore: get_user(username)
    UserStore-->>AuthBP: user record or None
    AuthBP->>AuthBP: check_password_hash(record.password_hash, password)
    alt Valid credentials
        AuthBP->>Session: set(username, role, must_change_password)
        AuthBP->>UserStore: update_last_login(username)
        AuthBP->>ActivityLog: log(user_login, username, ip)
        AuthBP-->>Browser: {success: true, redirect: "/"}
    else Invalid credentials
        AuthBP->>ActivityLog: log(user_login_failed, username, ip)
        AuthBP-->>Browser: {success: false, message: "Invalid credentials"}
    end
```

## Components and Interfaces

### UserStore (`dcm_pfsense_apt_manager/core/user_store.py`)

Manages persistent user records in a JSON file (`config/users.json`).

```python
class UserStore:
    def __init__(self, store_path: str):
        """Load or initialize the user store."""

    def get_user(self, username: str) -> Optional[dict]:
        """Return user record or None."""

    def list_users(self) -> list[dict]:
        """Return all user records (without password hashes)."""

    def create_user(self, username: str, password: str, role: str = 'admin') -> dict:
        """Create a new user. Raises ValueError if username exists or password < 10 chars."""

    def update_user(self, username: str, role: str = None, password: str = None, must_change_password: bool = None) -> dict:
        """Update user fields. Raises ValueError if password < 10 chars."""

    def delete_user(self, username: str) -> bool:
        """Delete a user. Raises ValueError if last admin."""

    def verify_password(self, username: str, password: str) -> Optional[dict]:
        """Verify credentials. Returns user record if valid, None otherwise."""

    def update_last_login(self, username: str) -> None:
        """Update the last_login timestamp for a user."""

    def _save(self) -> None:
        """Persist to disk with 0o600 permissions."""

    def _load(self) -> None:
        """Load from disk. Fall back to default admin on corruption."""

    @staticmethod
    def validate_password(password: str) -> bool:
        """Return True if password meets policy (>= 10 characters)."""
```

### Auth Blueprint (`dcm_pfsense_apt_manager/web/auth_routes.py`)

```python
auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """GET: render login page. POST: verify credentials, create session, return JSON."""

@auth_bp.route('/logout')
def logout():
    """Destroy session, redirect to login."""

@auth_bp.route('/change-password', methods=['POST'])
def change_password():
    """Change current user's password. Clears must_change_password flag."""
```

### User Management Blueprint (`dcm_pfsense_apt_manager/web/user_mgmt_routes.py`)

```python
user_mgmt_bp = Blueprint('user_mgmt', __name__, url_prefix='/users')

@user_mgmt_bp.before_request
def require_admin():
    """Require admin role for all user management routes."""

@user_mgmt_bp.route('/', methods=['GET'])
def list_users():
    """Return JSON list of all users (no password hashes)."""

@user_mgmt_bp.route('/', methods=['POST'])
def create_user():
    """Create a new user. Returns JSON."""

@user_mgmt_bp.route('/<username>', methods=['PUT'])
def update_user(username):
    """Update user role/password. Returns JSON."""

@user_mgmt_bp.route('/<username>', methods=['DELETE'])
def delete_user(username):
    """Delete a user. Returns JSON."""
```

### Auth Decorators (`dcm_pfsense_apt_manager/web/auth_helpers.py`)

```python
def login_required(f):
    """Redirect to login if no valid session."""

def role_required(role):
    """Return 403 if session user doesn't have the required role."""

def get_current_user() -> Optional[dict]:
    """Return the current user record from session, or None."""
```

### Activity Log Integration

Auth events are logged using the existing activity log infrastructure. A helper function writes NDJSON entries to a dedicated `auth_events.log` file that the `LogAggregator` can read:

```python
def log_auth_event(event_type: str, username: str, details: dict = None):
    """Append an auth event to the activity log.
    
    event_types: user_login, user_login_failed, user_logout, 
                 user_password_change, user_management
    """
```

### Template Changes

- `base.html` → replaced with `new-design/base.html` content, adding:
  - Logout link in navbar
  - Current username display in navbar
  - `must_change_password` modal (shown before welcome banner)
  - Preserved Jinja2 blocks: `title`, `extra_head`, `navbar`, `content`, `extra_scripts`
- `base_central.html` → updated navbar to include:
  - "Users" tab (admin-only, between Settings and Guide)
  - Logout link
  - Current username display
- `login.html` → adapted from `new-design/login.html`, updated `form action` to `/auth/login`
- `central_users.html` → new template for user management page

## Data Models

### User Record (stored in `users.json`)

```json
{
  "users": {
    "admin": {
      "username": "admin",
      "password_hash": "pbkdf2:sha256:...",
      "role": "admin",
      "must_change_password": true,
      "created_at": "2025-01-01T00:00:00Z",
      "last_login": null
    }
  }
}
```

Fields:
- `username` (str): Unique identifier, used as dict key
- `password_hash` (str): Werkzeug `generate_password_hash` output (pbkdf2:sha256)
- `role` (str): "admin" or "read_only" (extensible — no enum, just a string field)
- `must_change_password` (bool): When true, the base template shows the password change modal
- `created_at` (str): ISO 8601 timestamp of account creation
- `last_login` (str | null): ISO 8601 timestamp of last successful login

### Session Data (Flask session)

```python
session['user_id'] = username
session['username'] = username
session['role'] = role  # "admin" or "read_only"
session['must_change_password'] = True/False
```

### Auth Event Log Entry (NDJSON)

```json
{
  "timestamp": "2025-01-01T12:00:00Z",
  "event_type": "user_login",
  "username": "admin",
  "source_ip": "192.168.1.100",
  "details": {"target_username": "newuser"},
  "severity": "info"
}
```

Event types: `user_login`, `user_login_failed`, `user_logout`, `user_password_change`, `user_management`


## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Unauthenticated redirect

*For any* protected route in the application, a request without a valid session SHALL receive a redirect response (302) to the login page.

**Validates: Requirements 1.1**

### Property 2: Login session round-trip

*For any* user record in the UserStore, submitting the correct username and password to the login endpoint SHALL create a session containing that user's `username`, `role`, and `must_change_password` flag matching the stored values.

**Validates: Requirements 1.2, 5.1**

### Property 3: Generic error on invalid credentials

*For any* invalid credential pair (wrong username, wrong password, or both), the login endpoint SHALL return the same generic error message that does not reveal which field was incorrect.

**Validates: Requirements 1.3**

### Property 4: Logout destroys session

*For any* authenticated user, calling the logout endpoint SHALL clear all session data such that subsequent requests to protected routes are redirected to login.

**Validates: Requirements 1.4**

### Property 5: Password policy enforcement

*For any* string shorter than 10 characters, the password validation function SHALL reject it. *For any* string of 10 or more characters, the password validation function SHALL accept it.

**Validates: Requirements 4.1**

### Property 6: Password hashing invariant

*For any* user created or updated in the UserStore, the stored `password_hash` field SHALL be a valid Werkzeug hash (starting with `pbkdf2:sha256`) and SHALL verify against the original plaintext password using `check_password_hash`.

**Validates: Requirements 4.2, 4.3, 9.1**

### Property 7: Read-only role enforcement

*For any* user with the "read_only" role, all state-changing HTTP methods (POST, PUT, DELETE) to protected endpoints (including user management routes) SHALL return a 403 Forbidden response.

**Validates: Requirements 6.2, 7.7**

### Property 8: User record schema invariant

*For any* user record in the UserStore, the record SHALL contain all required fields: `username`, `password_hash`, `role`, `must_change_password`, `created_at`, and `last_login`.

**Validates: Requirements 9.4, 6.4**

### Property 9: User store file permissions

*For any* write operation to the UserStore file, the resulting file SHALL have permissions set to 0o600 (owner read-write only).

**Validates: Requirements 9.2**

### Property 10: Corrupted store fallback

*For any* corrupted or malformed JSON content in the UserStore file, loading the store SHALL fall back to creating a default admin user with username "admin", password hash verifying against "admin", and `must_change_password=True`.

**Validates: Requirements 9.3**

### Property 11: Migration preserves credentials

*For any* valid `web_credentials.json` file containing a username and password_hash, migration SHALL create an admin user in the new UserStore with the same username and password_hash, and `must_change_password` set to `False`.

**Validates: Requirements 10.1, 10.2**

### Property 12: Corrupted migration fallback

*For any* corrupted or unreadable `web_credentials.json` file, migration SHALL fall back to creating the default admin/admin account with `must_change_password=True`.

**Validates: Requirements 10.3**

### Property 13: New user creation sets must_change_password

*For any* user created via the admin user management endpoint, the new user record SHALL have `must_change_password` set to `True`.

**Validates: Requirements 7.4**

### Property 14: Last admin deletion prevention

*For any* UserStore containing exactly one admin user, attempting to delete that user SHALL raise an error and the user SHALL remain in the store.

**Validates: Requirements 7.6**

### Property 15: Password change round-trip

*For any* valid new password (>= 10 characters), after a user changes their password, the UserStore SHALL verify the new password and the `must_change_password` flag SHALL be cleared.

**Validates: Requirements 5.3**

### Property 16: Activity logging for auth events

*For any* auth-related action (login, failed login, logout, password change, user CRUD), the activity logger SHALL record an entry with the correct `event_type`, `username`, `timestamp`, and relevant details.

**Validates: Requirements 8.1, 8.2, 8.3, 8.4, 8.5**

### Property 17: User listing completeness

*For any* set of users in the UserStore, the list_users endpoint SHALL return all users with their `username`, `role`, `created_at`, and `last_login` fields, but SHALL NOT include `password_hash`.

**Validates: Requirements 7.2**

## Error Handling

| Scenario | Behavior |
|---|---|
| Invalid credentials | Return generic "Invalid credentials" message (no username/password distinction) |
| Password too short | Return 400 with descriptive error: "Password must be at least 10 characters" |
| Duplicate username on create | Return 409 with error: "Username already exists" |
| Delete last admin | Return 400 with error: "Cannot delete the last admin user" |
| Corrupted users.json | Log warning, fall back to default admin/admin account |
| Corrupted web_credentials.json | Log warning, fall back to default admin/admin account |
| Session expired/invalid | Redirect to login page (302) |
| Read-only user attempts write | Return 403 Forbidden with JSON error |
| Missing required fields in API request | Return 400 with descriptive validation error |

## Testing Strategy

### Dual Testing Approach

This feature uses both unit tests and property-based tests for comprehensive coverage:

- **Unit tests**: Verify specific examples, edge cases, integration points, and UI rendering
- **Property tests**: Verify universal properties across randomly generated inputs

### Property-Based Testing

- **Library**: [Hypothesis](https://hypothesis.readthedocs.io/) for Python
- **Configuration**: Minimum 100 iterations per property test (configured via Hypothesis profile in `conftest.py`)
- **Tag format**: Each test is tagged with a comment: `# Feature: user-authentication, Property {N}: {title}`
- **Each correctness property is implemented by a single property-based test**

### Unit Test Coverage

Unit tests focus on:
- Login page rendering (logo, brand title, public access)
- Session cookie attributes (HttpOnly, SameSite)
- Default admin creation on first startup
- Welcome banner ordering vs password change modal
- Base template Jinja2 block preservation
- Logo asset serving
- Integration: auth events appearing in central Activity Log
- API endpoint response structure validation

### Test Organization

- `tests/test_user_store.py` — UserStore class unit + property tests
- `tests/test_auth_routes.py` — Auth blueprint unit + property tests
- `tests/test_user_mgmt_routes.py` — User management blueprint unit + property tests
- `tests/test_auth_properties.py` — Cross-cutting property tests (migration, activity logging)

### Test Command

```bash
python -m pytest tests/ -x -q
```
