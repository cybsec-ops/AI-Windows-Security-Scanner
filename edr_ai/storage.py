from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .models import SecurityEvent, utc_now


class Store:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self.initialize()

    def connection(self) -> sqlite3.Connection:
        if not hasattr(self._local, "connection"):
            connection = sqlite3.connect(self.path, timeout=10)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA foreign_keys=ON")
            self._local.connection = connection
        return self._local.connection

    def initialize(self) -> None:
        connection = sqlite3.connect(self.path)
        connection.executescript("""
        PRAGMA journal_mode=WAL;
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
        connection.close()

    def add_event(self, event: SecurityEvent) -> bool:
        data = event.to_dict()
        try:
            with self.connection():
                self.connection().execute(
                    """INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (event.event_id, event.fingerprint(), event.timestamp, event.category,
                     event.source, event.endpoint_id, event.severity, event.risk_score,
                     int(event.simulation), event.correlation_id, event.incident_id,
                     json.dumps(data, separators=(",", ":"))),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def events(self, limit: int = 100, severity: str | None = None,
               category: str | None = None, endpoint: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        clauses, params = [], []
        for column, value in (("severity", severity), ("category", category), ("endpoint_id", endpoint)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.connection().execute(
            f"SELECT data FROM events {where} ORDER BY timestamp DESC LIMIT ?", (*params, limit)
        ).fetchall()
        return [json.loads(row["data"]) for row in rows]

    def summary(self) -> dict[str, Any]:
        connection = self.connection()
        total = connection.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
        real = connection.execute("SELECT COUNT(*) n FROM events WHERE simulation=0").fetchone()["n"]
        sev = {row["severity"]: row["n"] for row in connection.execute(
            "SELECT severity, COUNT(*) n FROM events GROUP BY severity")}
        endpoints = connection.execute(
            "SELECT COUNT(DISTINCT endpoint_id) n FROM events").fetchone()["n"]
        alerts = connection.execute(
            "SELECT COUNT(*) n FROM alerts WHERE status NOT IN ('resolved','false_positive','closed')"
        ).fetchone()["n"]
        incidents = connection.execute(
            "SELECT COUNT(*) n FROM incidents WHERE status NOT IN ('resolved','closed')"
        ).fetchone()["n"]
        risk = connection.execute(
            "SELECT COALESCE(MAX(risk_score),0) n FROM events WHERE timestamp >= datetime('now','-24 hours')"
        ).fetchone()["n"]
        return {"events": total, "genuine_events": real, "simulation_events": total - real,
                "active_endpoints": endpoints, "open_alerts": alerts,
                "active_incidents": incidents, "current_risk_score": round(risk, 1),
                "severity": sev, "updated_at": utc_now()}

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        return self.connection().execute(sql, params).fetchall()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        with self.connection():
            self.connection().execute(sql, params)

    def close(self) -> None:
        connection = getattr(self._local, "connection", None)
        if connection is not None:
            connection.close()
            del self._local.connection
