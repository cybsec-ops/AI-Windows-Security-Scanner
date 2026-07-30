from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any

from .events import utc_now
from .redaction import redact


class AuditLog:
    """Append-only, hash-chained JSONL audit history."""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        try:
            last = self.path.read_text(encoding="utf-8").splitlines()[-1]
            return str(json.loads(last)["hash"])
        except (IndexError, KeyError, json.JSONDecodeError, OSError):
            return "0" * 64

    def append(self, identity: str, operation: str, result: str, context: dict[str, Any]) -> str:
        with self._lock:
            record = {
                "timestamp": utc_now(),
                "identity": identity,
                "operation": operation,
                "result": result,
                "context": redact(context),
                "previous_hash": self._last_hash,
            }
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            record["hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(record, separators=(",", ":")) + "\n")
            self._last_hash = record["hash"]
            return record["hash"]
