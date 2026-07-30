from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse


DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}


@dataclass(frozen=True, slots=True)
class Indicator:
    indicator_type: str
    value: str
    provider: str
    confidence: int = 0
    threat_category: str = "unknown"
    first_seen: str | None = None
    last_seen: str | None = None
    expires_at: str | None = None
    tlp: str = "TLP:CLEAR"
    tags: tuple[str, ...] = field(default_factory=tuple)
    imported_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    )

    def __post_init__(self) -> None:
        if not 0 <= self.confidence <= 100:
            raise ValueError("confidence must be between 0 and 100")
        object.__setattr__(self, "value", normalize_indicator(self.indicator_type, self.value))

    @property
    def key(self) -> str:
        return hashlib.sha256(
            f"{self.indicator_type}:{self.value}".encode("utf-8")
        ).hexdigest()

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_indicator(indicator_type: str, value: str) -> str:
    kind = indicator_type.lower().strip()
    candidate = value.strip()
    if kind == "ip":
        return str(ipaddress.ip_address(candidate))
    if kind == "domain":
        candidate = candidate.rstrip(".").lower()
        if not DOMAIN.fullmatch(candidate):
            raise ValueError("invalid domain indicator")
        return candidate
    if kind == "url":
        parsed = urlparse(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("invalid URL indicator")
        return candidate
    if kind in {"hash", "md5", "sha1", "sha256"}:
        candidate = candidate.lower()
        detected = HASH_LENGTHS.get(len(candidate))
        if not detected or not re.fullmatch(r"[0-9a-f]+", candidate):
            raise ValueError("invalid hash indicator")
        if kind != "hash" and kind != detected:
            raise ValueError("hash length does not match indicator type")
        return candidate
    if kind == "cve":
        candidate = candidate.upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", candidate):
            raise ValueError("invalid CVE indicator")
        return candidate
    if kind == "email":
        if candidate.count("@") != 1 or " " in candidate:
            raise ValueError("invalid email indicator")
        return candidate.lower()
    raise ValueError(f"unsupported indicator type: {indicator_type}")


class IndicatorCache:
    def __init__(self):
        self._indicators: dict[str, Indicator] = {}

    def add(self, indicator: Indicator) -> bool:
        previous = self._indicators.get(indicator.key)
        if previous and previous.confidence >= indicator.confidence:
            return False
        self._indicators[indicator.key] = indicator
        return True

    def match(self, indicator_type: str, value: str) -> Indicator | None:
        normalized = normalize_indicator(indicator_type, value)
        key = hashlib.sha256(
            f"{indicator_type.lower().strip()}:{normalized}".encode("utf-8")
        ).hexdigest()
        return self._indicators.get(key)
