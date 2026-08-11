from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]


def _execute_script(connection: sqlite3.Connection, script: str) -> None:
    """Execute this repository's static DDL without sqlite3.executescript's implicit commit."""
    for statement in script.split(";"):
        if statement.strip():
            connection.execute(statement)


def _baseline(connection: sqlite3.Connection) -> None:
    _execute_script(connection, """
    CREATE TABLE IF NOT EXISTS events (
      event_id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL,
      timestamp TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL,
      endpoint_id TEXT NOT NULL, severity TEXT NOT NULL, risk_score REAL NOT NULL,
      simulation INTEGER NOT NULL DEFAULT 0, correlation_id TEXT, incident_id TEXT,
      data TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_events_filters ON events(severity, category, endpoint_id);
    CREATE TABLE IF NOT EXISTS alerts (
      alert_id TEXT PRIMARY KEY, event_id TEXT NOT NULL, detection_name TEXT NOT NULL,
      severity TEXT NOT NULL, confidence REAL NOT NULL, risk_score REAL NOT NULL,
      status TEXT NOT NULL DEFAULT 'new', owner TEXT NOT NULL DEFAULT '',
      notes TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      FOREIGN KEY(event_id) REFERENCES events(event_id)
    );
    CREATE TABLE IF NOT EXISTS incidents (
      incident_id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'new', owner TEXT NOT NULL DEFAULT '',
      alert_ids TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS indicators (
      indicator_type TEXT NOT NULL, value TEXT NOT NULL, provider TEXT NOT NULL,
      confidence REAL NOT NULL, category TEXT NOT NULL, first_seen TEXT,
      last_seen TEXT, expires_at TEXT, tlp TEXT NOT NULL, tags TEXT NOT NULL,
      imported_at TEXT NOT NULL, PRIMARY KEY(indicator_type, value, provider)
    );
    CREATE TABLE IF NOT EXISTS audit (
      sequence INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
      actor TEXT NOT NULL, operation TEXT NOT NULL, target TEXT NOT NULL,
      result TEXT NOT NULL, context TEXT NOT NULL, previous_hash TEXT NOT NULL,
      record_hash TEXT NOT NULL UNIQUE
    );
    CREATE TABLE IF NOT EXISTS quarantine (
      item_id TEXT PRIMARY KEY, original_path TEXT NOT NULL, stored_path TEXT NOT NULL,
      sha256 TEXT NOT NULL, size INTEGER NOT NULL, reason TEXT NOT NULL,
      created_at TEXT NOT NULL, restored_at TEXT, status TEXT NOT NULL
    );
    """)


def _identity_and_operations(connection: sqlite3.Connection) -> None:
    _execute_script(connection, """
    CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
      totp_secret_wrapped TEXT, failed_logins INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT, password_reset_required INTEGER NOT NULL DEFAULT 0,
      last_login_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      CHECK(role IN ('administrator','soc_analyst','viewer'))
    );
    CREATE TABLE IF NOT EXISTS sessions (
      session_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
      csrf_hash TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
      revoked_at TEXT, last_seen_at TEXT NOT NULL, client_ip TEXT, user_agent TEXT,
      FOREIGN KEY(user_id) REFERENCES users(user_id)
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, expires_at);
    CREATE TABLE IF NOT EXISTS service_tokens (
      token_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE,
      permissions TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
      revoked_at TEXT, last_used_at TEXT
    );
    CREATE TABLE IF NOT EXISTS integration_state (
      provider TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0,
      configured INTEGER NOT NULL DEFAULT 0, last_checked_at TEXT,
      last_success_at TEXT, checkpoint TEXT, state TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '', metrics TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS legal_holds (
      hold_id TEXT PRIMARY KEY, category TEXT NOT NULL, target_id TEXT,
      reason TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL,
      released_at TEXT
    );
    CREATE TABLE IF NOT EXISTS schema_migration_log (
      version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL
    );
    """)


MIGRATIONS = (
    Migration(1, "baseline_security_event_schema", _baseline),
    Migration(2, "identity_operations_and_legal_holds", _identity_and_operations),
)


def current_version(connection: sqlite3.Connection) -> int:
    connection.execute(
        "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS schema_migration_log (
        version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"""
    )
    row = connection.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
    if row is None:
        # A pre-migration database is baseline version 1 when its evidence table exists.
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'"
        ).fetchone()
        version = 1 if exists else 0
        connection.execute("INSERT INTO schema_version(version) VALUES(?)", (version,))
        return version
    return int(row[0])


def migrate(connection: sqlite3.Connection) -> list[int]:
    applied: list[int] = []
    connection.execute("PRAGMA foreign_keys=ON")
    version = current_version(connection)
    connection.commit()
    for migration in MIGRATIONS:
        if migration.version <= version:
            continue
        try:
            connection.execute("BEGIN IMMEDIATE")
            migration.apply(connection)
            connection.execute("UPDATE schema_version SET version=?", (migration.version,))
            connection.execute(
                """INSERT OR REPLACE INTO schema_migration_log(version,name,applied_at)
                   VALUES(?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))""",
                (migration.version, migration.name),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        applied.append(migration.version)
        version = migration.version
    return applied


def status(connection: sqlite3.Connection) -> dict:
    version = current_version(connection)
    return {
        "current_version": version,
        "latest_version": MIGRATIONS[-1].version,
        "pending": [
            {"version": item.version, "name": item.name}
            for item in MIGRATIONS if item.version > version
        ],
    }
