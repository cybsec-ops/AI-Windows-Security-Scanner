from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


VALID_SEVERITIES = {"informational", "low", "medium", "high", "critical"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(slots=True)
class SecurityEvent:
    category: str
    source: str
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=utc_now)
    endpoint_id: str | None = None
    hostname: str | None = None
    username: str | None = None
    process_name: str | None = None
    pid: int | None = None
    parent_pid: int | None = None
    executable_path: str | None = None
    command_line: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: str | None = None
    direction: str | None = None
    file_name: str | None = None
    file_size: int | None = None
    hashes: dict[str, str] = field(default_factory=dict)
    rule_id: str | None = None
    rule_version: str | None = None
    detection_name: str | None = None
    severity: str = "informational"
    confidence: int = 0
    risk_score: int = 0
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    threat_intelligence: list[dict[str, Any]] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    raw_event_ref: str | None = None
    response_action: str | None = None
    response_result: str | None = None
    correlation_id: str | None = None
    incident_id: str | None = None
    simulation: bool = False

    def __post_init__(self) -> None:
        self.category = self.category.strip()
        self.source = self.source.strip()
        if not self.category or not self.source:
            raise ValueError("category and source are required")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"invalid severity: {self.severity}")
        if not 0 <= self.confidence <= 100:
            raise ValueError("confidence must be between 0 and 100")
        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")
        for port in (self.source_port, self.destination_port):
            if port is not None and not 0 <= port <= 65535:
                raise ValueError("port must be between 0 and 65535")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "SecurityEvent":
        allowed = cls.__dataclass_fields__.keys()
        return cls(**{key: value[key] for key in allowed if key in value})
