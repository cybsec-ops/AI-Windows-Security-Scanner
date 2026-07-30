from __future__ import annotations

import hashlib
import json

from .logging_utils import redact
from .models import utc_now
from .storage import Store


class AuditLog:
    def __init__(self, store: Store):
        self.store = store

    def record(self, actor: str, operation: str, target: str, result: str, context: dict | None = None) -> str:
        row = self.store.query("SELECT record_hash FROM audit ORDER BY sequence DESC LIMIT 1")
        previous = row[0]["record_hash"] if row else "GENESIS"
        payload = {
            "timestamp": utc_now(), "actor": actor, "operation": operation,
            "target": target, "result": result, "context": redact(context or {}),
            "previous_hash": previous,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        self.store.execute(
            "INSERT INTO audit(timestamp,actor,operation,target,result,context,previous_hash,record_hash) VALUES(?,?,?,?,?,?,?,?)",
            (payload["timestamp"], actor, operation, target, result,
             json.dumps(payload["context"]), previous, digest),
        )
        return digest

    def verify(self) -> bool:
        previous = "GENESIS"
        for row in self.store.query("SELECT * FROM audit ORDER BY sequence"):
            payload = {key: row[key] for key in
                       ("timestamp", "actor", "operation", "target", "result", "previous_hash")}
            payload["context"] = json.loads(row["context"])
            if row["previous_hash"] != previous:
                return False
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            if hashlib.sha256(canonical.encode()).hexdigest() != row["record_hash"]:
                return False
            previous = row["record_hash"]
        return True
