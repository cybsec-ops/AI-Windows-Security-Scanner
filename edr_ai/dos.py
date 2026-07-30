from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .detection import explainable_risk
from .models import SecurityEvent


@dataclass
class TrafficFinding:
    detected: bool
    confidence: float
    severity: str
    metrics: dict
    evidence: dict


class DosDetector:
    """Sliding-window detector. It analyzes metadata and never generates traffic."""

    def __init__(self, window_seconds: int = 60, baseline_windows: int = 20):
        self.window = timedelta(seconds=max(10, window_seconds))
        self.events: deque[SecurityEvent] = deque(maxlen=100_000)
        self.history: deque[float] = deque(maxlen=max(5, baseline_windows))

    @staticmethod
    def _entropy(values: list[str]) -> float:
        if not values:
            return 0.0
        counts = Counter(values)
        return -sum((n / len(values)) * math.log2(n / len(values)) for n in counts.values())

    def observe(self, event: SecurityEvent) -> TrafficFinding:
        if event.category not in {"network", "http"}:
            return TrafficFinding(False, 0, "informational", {}, {})
        self.events.append(event)
        now = datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))
        while self.events and datetime.fromisoformat(
            self.events[0].timestamp.replace("Z", "+00:00")
        ) < now - self.window:
            self.events.popleft()
        count = len(self.events)
        current_rate = count / self.window.total_seconds()
        baseline = sum(self.history) / len(self.history) if self.history else current_rate
        variance = sum((x - baseline) ** 2 for x in self.history) / len(self.history) if self.history else 0
        deviation = (current_rate - baseline) / max(math.sqrt(variance), baseline * .15, .01)
        sources = [event.source_ip for event in self.events if event.source_ip]
        targets = Counter((event.destination_ip, event.destination_port) for event in self.events)
        syn = sum(1 for item in self.events if str(item.evidence.get("tcp_flags", "")).upper() == "SYN")
        failed = sum(1 for item in self.events if item.evidence.get("connection_result") in {"failed", "timeout"})
        distributed = len(set(sources)) >= 10 and self._entropy(sources) >= 2.5
        syn_ratio = syn / max(count, 1)
        failure_ratio = failed / max(count, 1)
        signals = [deviation >= 4, syn_ratio >= .75 and count >= 30,
                   failure_ratio >= .6 and count >= 30, distributed and deviation >= 2]
        confidence = min(.99, .35 + sum(signals) * .16 + min(max(deviation, 0), 10) * .025)
        detected = sum(signals) >= 2
        severity = "critical" if detected and confidence >= .85 else "high" if detected else "informational"
        metrics = {
            "events_in_window": count, "events_per_second": round(current_rate, 3),
            "baseline_per_second": round(baseline, 3), "standard_deviations": round(deviation, 2),
            "unique_sources": len(set(sources)), "source_entropy": round(self._entropy(sources), 2),
            "syn_ratio": round(syn_ratio, 3), "failure_ratio": round(failure_ratio, 3),
            "top_targets": [{"target": f"{ip}:{port}", "count": n}
                            for (ip, port), n in targets.most_common(5)],
        }
        if count and (not self.history or now.second < 2):
            self.history.append(current_rate)
        evidence = {"signals": {
            "traffic_deviation": signals[0], "syn_pattern": signals[1],
            "connection_failures": signals[2], "distributed_fan_in": signals[3],
        }, "window_seconds": int(self.window.total_seconds())}
        return TrafficFinding(detected, round(confidence, 2), severity, metrics, evidence)
