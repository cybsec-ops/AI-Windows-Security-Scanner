from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable


@dataclass(frozen=True, slots=True)
class TrafficSample:
    timestamp: datetime
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    bytes_count: int = 0
    syn: bool = False
    acknowledged: bool = True
    failed: bool = False


class DefensiveTrafficAnalyzer:
    """Sliding-window traffic anomaly detector; it never generates traffic."""

    def __init__(self, window_seconds: int = 60, baseline_windows: int = 20):
        if window_seconds < 5:
            raise ValueError("window_seconds must be at least 5")
        self.window = timedelta(seconds=window_seconds)
        self.samples: deque[TrafficSample] = deque()
        self.baselines: deque[float] = deque(maxlen=max(baseline_windows, 5))

    def observe(self, sample: TrafficSample) -> None:
        if sample.timestamp.tzinfo is None:
            raise ValueError("sample timestamp must be timezone-aware")
        self.samples.append(sample)
        cutoff = sample.timestamp - self.window
        while self.samples and self.samples[0].timestamp < cutoff:
            self.samples.popleft()

    @staticmethod
    def _entropy(values: Iterable[str]) -> float:
        counts = Counter(values)
        total = sum(counts.values())
        if not total:
            return 0.0
        return -sum((count / total) * math.log2(count / total) for count in counts.values())

    def analyze(self, now: datetime | None = None) -> dict:
        now = now or datetime.now(timezone.utc)
        cutoff = now - self.window
        current = [sample for sample in self.samples if sample.timestamp >= cutoff]
        seconds = self.window.total_seconds()
        pps = len(current) / seconds
        baseline = sum(self.baselines) / len(self.baselines) if self.baselines else pps
        deviation = pps / max(baseline, 0.01)
        syn = sum(1 for item in current if item.protocol.upper() == "TCP" and item.syn)
        incomplete = sum(1 for item in current if item.syn and not item.acknowledged)
        failures = sum(1 for item in current if item.failed)
        sources = Counter(item.source_ip for item in current)
        protocols = Counter(item.protocol.upper() for item in current)
        reasons: list[str] = []
        score = 0
        if len(self.baselines) >= 5 and deviation >= 3:
            score += min(round(deviation * 8), 35)
            reasons.append(f"traffic rate is {deviation:.1f}x the rolling baseline")
        if syn >= 20 and incomplete / max(syn, 1) >= 0.7:
            score += 30
            reasons.append("high proportion of incomplete TCP handshakes")
        if failures >= 20 and failures / max(len(current), 1) >= 0.5:
            score += 20
            reasons.append("high repeated-connection failure ratio")
        if len(sources) >= 10 and len(current) >= 50:
            score += 15
            reasons.append("distributed fan-in from multiple sources")
        if protocols.get("UDP", 0) >= 50 and protocols["UDP"] / max(len(current), 1) >= 0.8:
            score += 20
            reasons.append("UDP traffic dominates the anomalous window")
        score = min(score, 100)
        self.baselines.append(pps)
        severity = (
            "critical" if score >= 85 else "high" if score >= 65 else
            "medium" if score >= 40 else "low" if score >= 15 else "informational"
        )
        return {
            "packets_per_second": round(pps, 3),
            "bandwidth_bytes_per_second": round(sum(x.bytes_count for x in current) / seconds, 3),
            "baseline_packets_per_second": round(baseline, 3),
            "active_sources": len(sources),
            "top_sources": sources.most_common(10),
            "targeted_ports": Counter(x.destination_port for x in current).most_common(10),
            "source_ip_entropy": round(self._entropy(x.source_ip for x in current), 3),
            "confidence": score,
            "severity": severity,
            "reasons": reasons,
            "sample_count": len(current),
        }
