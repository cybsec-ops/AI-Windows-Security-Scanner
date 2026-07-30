from __future__ import annotations

from dataclasses import dataclass


SEVERITY_WEIGHT = {
    "informational": 0,
    "low": 15,
    "medium": 35,
    "high": 60,
    "critical": 85,
}


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int
    severity: str
    explanation: tuple[str, ...]


def assess_risk(
    severity: str,
    confidence: int,
    *,
    signature_match: bool = False,
    threat_intel_match: bool = False,
    correlated_events: int = 0,
) -> RiskAssessment:
    if severity not in SEVERITY_WEIGHT:
        raise ValueError("unsupported severity")
    if not 0 <= confidence <= 100:
        raise ValueError("confidence must be between 0 and 100")

    explanation = [f"severity={severity} contributes {SEVERITY_WEIGHT[severity]}"]
    score = SEVERITY_WEIGHT[severity] + round(confidence * 0.15)
    explanation.append(f"confidence={confidence}% contributes {round(confidence * 0.15)}")
    if signature_match:
        score += 15
        explanation.append("verified signature match contributes 15")
    if threat_intel_match:
        score += 10
        explanation.append("active threat-intelligence match contributes 10")
    correlation = min(max(correlated_events - 1, 0) * 3, 12)
    if correlation:
        score += correlation
        explanation.append(f"correlation contributes {correlation}")
    score = min(score, 100)
    level = (
        "critical" if score >= 85 else
        "high" if score >= 65 else
        "medium" if score >= 40 else
        "low" if score >= 15 else
        "informational"
    )
    return RiskAssessment(score, level, tuple(explanation))
