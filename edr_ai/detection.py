from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass
from typing import Callable

from .models import SecurityEvent


@dataclass(frozen=True)
class Rule:
    rule_id: str
    version: str
    name: str
    severity: str
    confidence: float
    tactic: str
    technique: str
    reason: str
    response: str
    false_positives: str
    predicate: Callable[[SecurityEvent], bool]


def _command(event: SecurityEvent) -> str:
    return f"{event.process_name} {event.command_line}".lower()


RULES = (
    Rule("EDR-PS-001", "1.0.0", "Encoded PowerShell execution", "high", .88,
         "Execution", "T1059.001", "PowerShell invoked with an encoded-command switch.",
         "Validate the command, isolate the endpoint if malicious, and collect the process tree.",
         "Authorized administration scripts can use encoding.",
         lambda e: "powershell" in _command(e) and bool(re.search(r"(?i)(-enc|-encodedcommand)\s+\S+", e.command_line))),
    Rule("EDR-CRED-001", "1.0.0", "Credential access tool indicator", "critical", .94,
         "Credential Access", "T1003", "Process metadata contains a known credential-dumping tool name.",
         "Contain the endpoint and rotate potentially exposed credentials.",
         "Security testing tools in an approved lab.",
         lambda e: any(name in _command(e) for name in ("mimikatz", "procdump")) and
         any(target in _command(e) for target in ("lsass", "mimikatz"))),
    Rule("EDR-LOLBIN-001", "1.0.0", "Suspicious LOLBin network execution", "high", .82,
         "Defense Evasion", "T1218", "A signed utility is used with a remote resource or script.",
         "Review the full command line and parent process; block the payload if unauthorized.",
         "Software deployment and enterprise management tools.",
         lambda e: any(binary in _command(e) for binary in ("certutil", "mshta", "regsvr32", "rundll32")) and
         any(marker in _command(e) for marker in ("http://", "https://", "javascript:", "scrobj.dll"))),
    Rule("EDR-PERSIST-001", "1.0.0", "Startup persistence modification", "medium", .78,
         "Persistence", "T1060", "A user or machine Run key was modified.",
         "Confirm the autorun owner and remove it only after analyst validation.",
         "Legitimate installers commonly create startup entries.",
         lambda e: e.category == "registry" and "\\currentversion\\run" in str(e.evidence).lower()),
)

SEVERITY_WEIGHT = {"informational": 0, "low": 20, "medium": 45, "high": 70, "critical": 90}


def explainable_risk(severity: str, confidence: float, intel_matches: int = 0,
                     prevalence_factor: float = 0) -> tuple[float, dict]:
    base = SEVERITY_WEIGHT[severity]
    confidence_points = confidence * 8
    intel_points = min(intel_matches * 7, 14)
    anomaly_points = min(max(prevalence_factor, 0) * 8, 8)
    score = min(100, base + confidence_points + intel_points + anomaly_points)
    return round(score, 1), {
        "severity_base": base, "confidence_points": round(confidence_points, 1),
        "threat_intelligence_points": intel_points,
        "anomaly_points": round(anomaly_points, 1), "maximum": 100,
    }


class DetectionEngine:
    def evaluate(self, event: SecurityEvent) -> list[SecurityEvent]:
        detections = []
        for rule in RULES:
            if not rule.predicate(event):
                continue
            detected = SecurityEvent.from_dict(event.to_dict())
            detected.rule_id, detected.rule_version = rule.rule_id, rule.version
            detected.severity, detected.confidence = rule.severity, rule.confidence
            detected.mitre_tactic, detected.mitre_technique = rule.tactic, rule.technique
            detected.risk_score, explanation = explainable_risk(
                rule.severity, rule.confidence, len(event.threat_matches)
            )
            detected.evidence = {
                **event.evidence, "detection_name": rule.name, "reason": rule.reason,
                "recommended_response": rule.response, "false_positive_considerations": rule.false_positives,
                "risk_explanation": explanation,
            }
            detections.append(detected)
        return detections


def looks_like_base64(value: str) -> bool:
    try:
        return len(value) >= 16 and base64.b64encode(base64.b64decode(value)).decode().rstrip("=") == value.rstrip("=")
    except (ValueError, UnicodeError):
        return False
