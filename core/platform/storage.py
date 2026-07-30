from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .events import SecurityEvent


class EventStore:
    def __init__(self, database_path: Path):
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._connections: set[sqlite3.Connection] = set()
        self._connections_lock = threading.Lock()
        self.initialize()

    def _connection(self) -> sqlite3.Connection:
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = sqlite3.connect(self.database_path, timeout=10, check_same_thread=False)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA foreign_keys=ON")
            self._local.connection = connection
            with self._connections_lock:
                self._connections.add(connection)
        return connection

    def initialize(self) -> None:
        connection = self._connection()
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS security_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                endpoint_id TEXT,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
                correlation_id TEXT,
                incident_id TEXT,
                simulation INTEGER NOT NULL DEFAULT 0,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_events_filters
                ON security_events(severity, category, endpoint_id);
            """
        )
        connection.commit()

    def close(self) -> None:
        with self._connections_lock:
            connections = tuple(self._connections)
            self._connections.clear()
        for connection in connections:
            connection.close()
        self._local.connection = None

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def add_event(self, event: SecurityEvent) -> bool:
        payload = json.dumps(event.to_dict(), separators=(",", ":"), ensure_ascii=False)
        cursor = self._connection().execute(
            """INSERT OR IGNORE INTO security_events
               (event_id,timestamp,category,source,endpoint_id,severity,risk_score,
                correlation_id,incident_id,simulation,payload)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                event.event_id, event.timestamp, event.category, event.source,
                event.endpoint_id, event.severity, event.risk_score,
                event.correlation_id, event.incident_id, int(event.simulation), payload,
            ),
        )
        self._connection().commit()
        return cursor.rowcount == 1

    def list_events(
        self,
        *,
        severity: str | None = None,
        category: str | None = None,
        endpoint_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
        include_simulation: bool = False,
    ) -> list[dict[str, Any]]:
        limit = min(max(int(limit), 1), 1000)
        offset = max(int(offset), 0)
        clauses = ["1=1"]
        values: list[Any] = []
        for column, value in (
            ("severity", severity), ("category", category), ("endpoint_id", endpoint_id)
        ):
            if value:
                clauses.append(f"{column} = ?")
                values.append(value)
        if not include_simulation:
            clauses.append("simulation = 0")
        values.extend((limit, offset))
        rows = self._connection().execute(
            f"SELECT payload FROM security_events WHERE {' AND '.join(clauses)} "
            "ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            values,
        ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def overview(self) -> dict[str, Any]:
        connection = self._connection()
        total = connection.execute(
            "SELECT COUNT(*) FROM security_events WHERE simulation = 0"
        ).fetchone()[0]
        severities = dict(
            connection.execute(
                """SELECT severity, COUNT(*) FROM security_events
                   WHERE simulation = 0 GROUP BY severity"""
            ).fetchall()
        )
        endpoints = connection.execute(
            """SELECT COUNT(DISTINCT endpoint_id) FROM security_events
               WHERE simulation = 0 AND endpoint_id IS NOT NULL"""
        ).fetchone()[0]
        return {"events": total, "active_endpoints": endpoints, "alerts_by_severity": severities}
