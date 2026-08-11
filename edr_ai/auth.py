from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .audit import AuditLog
from .models import utc_now
from .storage import Store

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHashError, VerifyMismatchError
except ImportError:  # Fail closed; do not silently substitute weaker password hashing.
    PasswordHasher = None
    InvalidHashError = VerifyMismatchError = ValueError


ROLE_PERMISSIONS = {
    "administrator": {
        "telemetry.read", "evidence.read", "alerts.manage", "incidents.manage",
        "scans.run", "ioc.manage", "response.request", "response.approve",
        "quarantine.manage", "users.manage", "integrations.manage", "settings.manage",
        "reports.read", "audit.read",
    },
    "soc_analyst": {
        "telemetry.read", "evidence.read", "alerts.manage", "incidents.manage",
        "scans.run", "ioc.manage", "response.request", "reports.read",
    },
    "viewer": {"telemetry.read", "reports.read"},
}
ALL_PERMISSIONS = set().union(*ROLE_PERMISSIONS.values())


@dataclass(frozen=True)
class Principal:
    subject: str
    username: str
    role: str
    permissions: frozenset[str]
    auth_type: str
    csrf_hash: str = ""

    def permits(self, permission: str) -> bool:
        return permission in self.permissions


def _hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _future(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


class AuthService:
    def __init__(self, store: Store, audit: AuditLog, session_seconds: int = 3600):
        self.store, self.audit = store, audit
        self.session_seconds = max(300, min(session_seconds, 86400))
        self._hasher = PasswordHasher() if PasswordHasher else None

    @property
    def password_auth_available(self) -> bool:
        return self._hasher is not None

    def bootstrap_admin(self, username: str, password: str) -> str:
        if not self._hasher:
            raise RuntimeError("Argon2id support is unavailable; install pinned runtime dependencies")
        if self.store.query("SELECT 1 FROM users LIMIT 1"):
            raise ValueError("bootstrap is allowed only when no users exist")
        self._validate_password(password)
        user_id, now = str(uuid.uuid4()), utc_now()
        self.store.execute(
            """INSERT INTO users(user_id,username,password_hash,role,created_at,updated_at)
               VALUES(?,?,?,?,?,?)""",
            (user_id, username.strip(), self._hasher.hash(password), "administrator", now, now),
        )
        self.audit.record(f"user:{user_id}", "administrator_bootstrap", user_id, "success")
        return user_id

    @staticmethod
    def _validate_password(password: str) -> None:
        if len(password) < 14 or len(password) > 1024:
            raise ValueError("password must contain between 14 and 1024 characters")
        if password.lower() == password or password.upper() == password or not any(c.isdigit() for c in password):
            raise ValueError("password must include upper-case, lower-case, and numeric characters")

    def login(self, username: str, password: str, client_ip: str, user_agent: str) -> dict:
        if not self._hasher:
            raise RuntimeError("local authentication is blocked because Argon2id is unavailable")
        rows = self.store.query("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username.strip(),))
        row = rows[0] if rows else None
        now = datetime.now(timezone.utc)
        locked = row and row["locked_until"] and datetime.fromisoformat(
            row["locked_until"].replace("Z", "+00:00")
        ) > now
        valid = False
        if row and row["active"] and not locked and row["password_hash"]:
            try:
                valid = self._hasher.verify(row["password_hash"], password)
            except (VerifyMismatchError, InvalidHashError):
                valid = False
        if not valid:
            if row:
                failures = int(row["failed_logins"]) + 1
                lock_until = _future(min(900, 2 ** min(failures, 9))) if failures >= 5 else None
                self.store.execute(
                    "UPDATE users SET failed_logins=?,locked_until=?,updated_at=? WHERE user_id=?",
                    (failures, lock_until, utc_now(), row["user_id"]),
                )
            self.audit.record("anonymous", "login", username[:100], "failure", {"client_ip": client_ip})
            raise ValueError("invalid credentials or account unavailable")
        if self._hasher.check_needs_rehash(row["password_hash"]):
            self.store.execute("UPDATE users SET password_hash=? WHERE user_id=?",
                               (self._hasher.hash(password), row["user_id"]))
        token, csrf, session_id = secrets.token_urlsafe(48), secrets.token_urlsafe(32), str(uuid.uuid4())
        self.store.execute(
            """INSERT INTO sessions(session_id,user_id,token_hash,csrf_hash,created_at,expires_at,
               last_seen_at,client_ip,user_agent) VALUES(?,?,?,?,?,?,?,?,?)""",
            (session_id, row["user_id"], _hash_token(token), _hash_token(csrf), utc_now(),
             _future(self.session_seconds), utc_now(), client_ip[:100], user_agent[:500]),
        )
        self.store.execute(
            """UPDATE users SET failed_logins=0,locked_until=NULL,last_login_at=?,
               updated_at=? WHERE user_id=?""", (utc_now(), utc_now(), row["user_id"])
        )
        self.audit.record(f"user:{row['user_id']}", "login", session_id, "success",
                          {"client_ip": client_ip})
        return {"session_token": token, "csrf_token": csrf, "expires_at": _future(self.session_seconds)}

    def authenticate(self, token: str) -> Principal | None:
        if not token:
            return None
        digest, now = _hash_token(token), utc_now()
        rows = self.store.query(
            """SELECT s.*,u.username,u.role,u.active FROM sessions s JOIN users u USING(user_id)
               WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>?""", (digest, now)
        )
        if rows and rows[0]["active"]:
            row = rows[0]
            self.store.execute("UPDATE sessions SET last_seen_at=? WHERE session_id=?",
                               (now, row["session_id"]))
            return Principal(row["user_id"], row["username"], row["role"],
                             frozenset(ROLE_PERMISSIONS[row["role"]]), "session", row["csrf_hash"])
        rows = self.store.query(
            """SELECT * FROM service_tokens WHERE token_hash=? AND revoked_at IS NULL
               AND expires_at>?""", (digest, now)
        )
        if rows:
            row = rows[0]
            permissions = frozenset(json.loads(row["permissions"])) & ALL_PERMISSIONS
            self.store.execute("UPDATE service_tokens SET last_used_at=? WHERE token_id=?",
                               (now, row["token_id"]))
            return Principal(row["token_id"], row["name"], "service_account",
                             permissions, "service_token")
        return None

    def csrf_valid(self, principal: Principal, supplied: str) -> bool:
        return principal.auth_type != "session" or (
            bool(supplied) and secrets.compare_digest(principal.csrf_hash, _hash_token(supplied))
        )

    def logout(self, token: str, principal: Principal) -> None:
        digest = _hash_token(token)
        if principal.auth_type == "session":
            self.store.execute("UPDATE sessions SET revoked_at=? WHERE token_hash=?", (utc_now(), digest))
        self.audit.record(principal.subject, "logout", principal.username, "success")

    def list_users(self) -> list[dict]:
        return [dict(row) for row in self.store.query(
            """SELECT user_id,username,role,active,last_login_at,created_at,updated_at,
               (SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.user_id
                AND s.revoked_at IS NULL AND s.expires_at>?) active_sessions
               FROM users u ORDER BY username""", (utc_now(),)
        )]
