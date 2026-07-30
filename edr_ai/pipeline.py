from __future__ import annotations

import logging
from collections import deque

from .detection import DetectionEngine
from .dos import DosDetector
from .incidents import CaseManager
from .models import SecurityEvent
from .storage import Store
from .threat_intel import ThreatIntel


class EventPipeline:
    def __init__(self, store: Store, cases: CaseManager, logger: logging.Logger):
        self.store, self.cases, self.logger = store, cases, logger
        self.detection, self.dos, self.intel = DetectionEngine(), DosDetector(), ThreatIntel(store)
        self.recent_dos = deque(maxlen=100)

    def ingest(self, payload: dict) -> dict:
        event = SecurityEvent.from_dict(payload)
        if event.simulation and event.source != "simulation":
            raise ValueError("simulated events must use the simulation source label")
        event.threat_matches.extend(self._enrich(event))
        inserted = self.store.add_event(event)
        if not inserted:
            return {"accepted": False, "duplicate": True, "event_id": event.event_id}
        alerts = []
        for detection in self.detection.evaluate(event):
            detection.event_id = event.event_id
            # Store detection on the canonical event without creating duplicate raw evidence.
            self.store.execute(
                """UPDATE events SET severity=?,risk_score=?,data=? WHERE event_id=?""",
                (detection.severity, detection.risk_score,
                 __import__("json").dumps(detection.to_dict(), separators=(",", ":")), event.event_id),
            )
            alerts.append(self.cases.create_alert(
                event.event_id, detection.evidence["detection_name"], detection.severity,
                detection.confidence, detection.risk_score
            ))
        finding = self.dos.observe(event)
        if finding.detected:
            self.recent_dos.append({"timestamp": event.timestamp, "severity": finding.severity,
                                    "confidence": finding.confidence, "metrics": finding.metrics,
                                    "evidence": finding.evidence})
        self.logger.info("Security event accepted", extra={
            "operation": "event_ingest", "result": "accepted",
            "correlation_id": event.correlation_id,
        })
        return {"accepted": True, "duplicate": False, "event_id": event.event_id,
                "alerts": alerts, "dos_finding": self.recent_dos[-1] if finding.detected else None}

    def _enrich(self, event: SecurityEvent) -> list[dict]:
        matches = []
        for kind, value in (("ip", event.source_ip), ("ip", event.destination_ip),
                            ("sha256", event.hashes.get("sha256"))):
            if value:
                matches.extend(self.intel.match(kind, value))
        return matches
