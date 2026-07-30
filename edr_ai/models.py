from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITIES = {"informational", "low", "medium", "high", "critical"}
EVENT_CATEGORIES = {
    "process", "network", "file", "authentication", "registry", "service",
    "dns", "http", "scan", "system", "threat_intelligence",
}
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sanitize_text(value: Any, limit: int = 4096) -> str:
    return _CONTROL.sub("", str(value or ""))[:limit]


def _ip(value: str | None) -> str | None:
    if not value:
        return None
    return str(ipaddress.ip_address(value))


@dataclass
class SecurityEvent:
    category: str
    source: str
    endpoint_id: str
    timestamp: str = field(default_factory=utc_now)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    hostname: str = ""
    username: str = ""
    session: str = ""
    process_name: str = ""
    pid: int | None = None
    parent_pid: int | None = None
    executable_path: str = ""
    command_line: str = ""
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: str = ""
    direction: str = ""
    file_name: str = ""
    file_size: int | None = None
    hashes: dict[str, str] = field(default_factory=dict)
    rule_id: str = ""
    rule_version: str = ""
    severity: str = "informational"
    confidence: float = 0.0
    risk_score: float = 0.0
    mitre_tactic: str = ""
    mitre_technique: str = ""
    threat_matches: list[dict[str, Any]] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    raw_event_reference: str = ""
    response_action: str = ""
    response_result: str = ""
    correlation_id: str = ""
    incident_id: str = ""
    simulation: bool = False

    def validate(self) -> "SecurityEvent":
        if self.category not in EVENT_CATEGORIES:
            raise ValueError(f"Unsupported event category: {self.category}")
        if not self.source or not self.endpoint_id:
            raise ValueError("source and endpoint_id are required")
        parsed = datetime.fromisoformat(self.timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        self.timestamp = parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        self.source_ip, self.destination_ip = _ip(self.source_ip), _ip(self.destination_ip)
        for port in (self.source_port, self.destination_port):
            if port is not None and not 0 <= int(port) <= 65535:
                raise ValueError("port must be between 0 and 65535")
        if self.severity not in SEVERITIES:
            raise ValueError("invalid severity")
        if not 0 <= float(self.confidence) <= 1 or not 0 <= float(self.risk_score) <= 100:
            raise ValueError("confidence or risk score outside allowed range")
        for name in (
            "source", "endpoint_id", "hostname", "username", "session", "process_name",
            "executable_path", "command_line", "protocol", "direction", "file_name",
            "rule_id", "rule_version", "mitre_tactic", "mitre_technique",
        ):
            setattr(self, name, sanitize_text(getattr(self, name)))
        self.evidence = json.loads(json.dumps(self.evidence, default=str))
        return self

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityEvent":
        allowed = cls.__dataclass_fields__.keys()
        return cls(**{key: value for key, value in data.items() if key in allowed}).validate()

    def fingerprint(self) -> str:
        basis = "|".join(
            [self.timestamp, self.source, self.endpoint_id, self.category,
             self.process_name, self.command_line, self.source_ip or "",
             self.destination_ip or "", self.file_name, self.raw_event_reference]
        )
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()
