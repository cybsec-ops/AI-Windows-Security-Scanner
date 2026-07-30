from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime, timezone
from typing import Any

from .models import utc_now
from .storage import Store

TYPES = {"ip", "domain", "url", "sha256", "sha1", "md5", "email", "cve"}


def normalize_indicator(kind: str, value: str) -> tuple[str, str]:
    kind, value = kind.lower().strip(), value.strip()
    if kind not in TYPES:
        raise ValueError("unsupported indicator type")
    if kind == "ip":
        value = str(ipaddress.ip_address(value))
    elif kind in {"sha256", "sha1", "md5"}:
        expected = {"sha256": 64, "sha1": 40, "md5": 32}[kind]
        value = value.lower()
        if len(value) != expected or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("invalid hash")
    elif kind == "cve":
        value = value.upper()
        if not value.startswith("CVE-"):
            raise ValueError("invalid CVE")
    else:
        value = value.lower()
    if len(value) > 2048:
        raise ValueError("indicator too long")
    return kind, value


class ThreatIntel:
    def __init__(self, store: Store):
        self.store = store

    def import_indicators(self, indicators: list[dict[str, Any]], provider: str = "manual") -> dict:
        imported, rejected = 0, []
        for index, item in enumerate(indicators):
            try:
                kind, value = normalize_indicator(item["type"], item["value"])
                confidence = float(item.get("confidence", .5))
                if not 0 <= confidence <= 1:
                    raise ValueError("confidence outside 0..1")
                self.store.execute(
                    """INSERT INTO indicators VALUES (?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(indicator_type,value,provider) DO UPDATE SET
                       confidence=excluded.confidence, category=excluded.category,
                       last_seen=excluded.last_seen, expires_at=excluded.expires_at,
                       tlp=excluded.tlp, tags=excluded.tags""",
                    (kind, value, provider[:100], confidence, str(item.get("category", "unknown"))[:100],
                     item.get("first_seen"), item.get("last_seen"), item.get("expires_at"),
                     str(item.get("tlp", "TLP:CLEAR"))[:20],
                     ",".join(str(x)[:50] for x in item.get("tags", [])), utc_now()),
                )
                imported += 1
            except (KeyError, TypeError, ValueError) as exc:
                rejected.append({"index": index, "error": str(exc)})
        return {"imported": imported, "rejected": rejected, "provider": provider}

    def match(self, kind: str, value: str) -> list[dict]:
        kind, value = normalize_indicator(kind, value)
        rows = self.store.query(
            """SELECT * FROM indicators WHERE indicator_type=? AND value=?
               AND (expires_at IS NULL OR expires_at > ?)""", (kind, value, utc_now())
        )
        return [dict(row) for row in rows]
