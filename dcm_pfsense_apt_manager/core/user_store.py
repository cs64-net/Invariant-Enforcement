"""Persistent multi-user credential store backed by a JSON file.

Manages user records (username, password_hash, role, metadata) and enforces
password policy, role constraints, and secure file permissions.
"""

import json
import os
import stat
from datetime import datetime, timezone
from typing import Optional

import werkzeug.security as _wsec

# Required fields for every user record
_REQUIRED_FIELDS = {
    "username", "password_hash", "role",
    "must_change_password", "created_at", "last_login",
}


class UserStore:
    """Read/write user records from a JSON file at *store_path*."""

    def __init__(self, store_path: str):
        self.store_path = store_path
        self._users: dict[str, dict] = {}
        self._load()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _load(self) -> None:
        """Load users from disk. Fall back to default admin on any error."""
        if os.path.exists(self.store_path):
            try:
                with open(self.store_path, "r") as fh:
                    data = json.load(fh)
                if not isinstance(data, dict) or "users" not in data:
                    raise ValueError("missing 'users' key")
                users = data["users"]
                if not isinstance(users, dict):
                    raise ValueError("'users' is not a dict")
                # Validate every record has the required fields
                for uname, record in users.items():
                    if not isinstance(record, dict):
                        raise ValueError(f"record for {uname} is not a dict")
                    if not _REQUIRED_FIELDS.issubset(record.keys()):
                        raise ValueError(f"record for {uname} missing fields")
                self._users = users
                return
            except Exception:
                # Corrupted file – fall through to default admin
                pass

        # No file or corrupted → create default admin
        self._create_default_admin()
        self._save()

    def _save(self) -> None:
        """Persist users to disk with ``0o600`` permissions."""
        os.makedirs(os.path.dirname(self.store_path) or ".", exist_ok=True)
        with open(self.store_path, "w") as fh:
            json.dump({"users": self._users}, fh, indent=2)
        os.chmod(self.store_path, stat.S_IRUSR | stat.S_IWUSR)  # 0o600

    # ------------------------------------------------------------------
    # Default admin
    # ------------------------------------------------------------------

    def _create_default_admin(self) -> None:
        """Bootstrap the store with the default admin/admin account."""
        now = datetime.now(timezone.utc).isoformat()
        self._users = {
            "admin": {
                "username": "admin",
                "password_hash": _wsec.generate_password_hash(
                    "admin", method="pbkdf2:sha256"
                ),
                "role": "admin",
                "must_change_password": True,
                "created_at": now,
                "last_login": None,
            }
        }

    # ------------------------------------------------------------------
    # Password policy
    # ------------------------------------------------------------------

    @staticmethod
    def validate_password(password: str) -> bool:
        """Return ``True`` if *password* meets the minimum-length policy."""
        return len(password) >= 10

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------

    def get_user(self, username: str) -> Optional[dict]:
        """Return the full user dict or ``None``."""
        return self._users.get(username)

    def list_users(self) -> list:
        """Return all user records *without* the ``password_hash`` field."""
        result = []
        for record in self._users.values():
            entry = {k: v for k, v in record.items() if k != "password_hash"}
            result.append(entry)
        return result

    def create_user(self, username: str, password: str, role: str = "admin") -> dict:
        """Create a new user.

        Raises ``ValueError`` if the username already exists or the password
        does not meet the policy.
        """
        if username in self._users:
            raise ValueError("Username already exists")
        if not self.validate_password(password):
            raise ValueError("Password must be at least 10 characters")

        now = datetime.now(timezone.utc).isoformat()
        record = {
            "username": username,
            "password_hash": _wsec.generate_password_hash(
                password, method="pbkdf2:sha256"
            ),
            "role": role,
            "must_change_password": True,
            "created_at": now,
            "last_login": None,
        }
        self._users[username] = record
        self._save()
        return record

    def update_user(
        self,
        username: str,
        role: str = None,
        password: str = None,
        must_change_password: bool = None,
    ) -> dict:
        """Update specified fields on an existing user.

        Raises ``ValueError`` if the password is provided but invalid.
        """
        record = self._users.get(username)
        if record is None:
            raise ValueError("User not found")

        if password is not None:
            if not self.validate_password(password):
                raise ValueError("Password must be at least 10 characters")
            record["password_hash"] = _wsec.generate_password_hash(
                password, method="pbkdf2:sha256"
            )

        if role is not None:
            record["role"] = role

        if must_change_password is not None:
            record["must_change_password"] = must_change_password

        self._save()
        return record

    def delete_user(self, username: str) -> bool:
        """Delete a user.

        Raises ``ValueError`` if this would remove the last admin.
        """
        if username not in self._users:
            raise ValueError("User not found")

        # Count admins
        admin_count = sum(
            1 for u in self._users.values() if u.get("role") == "admin"
        )
        if self._users[username].get("role") == "admin" and admin_count <= 1:
            raise ValueError("Cannot delete the last admin user")

        del self._users[username]
        self._save()
        return True

    # ------------------------------------------------------------------
    # Authentication helpers
    # ------------------------------------------------------------------

    def verify_password(self, username: str, password: str) -> Optional[dict]:
        """Return the user record if credentials are valid, else ``None``."""
        record = self._users.get(username)
        if record is None:
            return None
        if _wsec.check_password_hash(record["password_hash"], password):
            return record
        return None

    def update_last_login(self, username: str) -> None:
        """Set ``last_login`` to the current UTC ISO-8601 timestamp."""
        record = self._users.get(username)
        if record is not None:
            record["last_login"] = datetime.now(timezone.utc).isoformat()
            self._save()


def migrate_from_basic_auth(old_creds_path: str, user_store: UserStore) -> None:
    """Migrate credentials from the old ``web_credentials.json`` Basic Auth file.

    Reads *old_creds_path*, extracts the ``username`` and ``password_hash``,
    and inserts the user directly into *user_store* as an admin with
    ``must_change_password=False``.  The existing hash is preserved (no
    re-hashing) so the user can keep logging in with their current password.

    On **any** error (file not found, JSON parse failure, missing fields) the
    function silently returns, leaving the store untouched — the ``UserStore``
    constructor will have already created a default admin account.
    """
    try:
        with open(old_creds_path, "r") as fh:
            data = json.load(fh)

        username = data["username"]
        password_hash = data["password_hash"]

        if not isinstance(username, str) or not isinstance(password_hash, str):
            raise ValueError("username and password_hash must be strings")

        now = datetime.now(timezone.utc).isoformat()
        user_store._users[username] = {
            "username": username,
            "password_hash": password_hash,
            "role": "admin",
            "must_change_password": False,
            "created_at": now,
            "last_login": None,
        }
        user_store._save()
    except Exception:
        # File missing, corrupted JSON, missing keys, etc.
        # The UserStore constructor already created a default admin,
        # so there is nothing extra to do here.
        return
