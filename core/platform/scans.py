from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from uuid import uuid4

from .events import SecurityEvent, utc_now
from .paths import confined_path
from .risk import assess_risk
from .storage import EventStore


Analyzer = Callable[[str], dict]


@dataclass(slots=True)
class ScanJob:
    scan_id: str
    scan_type: str
    scope: str
    status: str = "queued"
    started_at: str | None = None
    finished_at: str | None = None
    current_object: str | None = None
    total_objects: int = 0
    processed_objects: int = 0
    findings: dict[str, int] = field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0}
    )
    error: str | None = None
    _cancel: threading.Event = field(default_factory=threading.Event, repr=False)
    _pause: threading.Event = field(default_factory=threading.Event, repr=False)

    def public(self) -> dict:
        value = {
            "scan_id": self.scan_id,
            "scan_type": self.scan_type,
            "scope": self.scope,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "current_object": self.current_object,
            "total_objects": self.total_objects,
            "processed_objects": self.processed_objects,
            "findings": dict(self.findings),
            "error": self.error,
        }
        value["progress"] = round(
            self.processed_objects / self.total_objects * 100, 1
        ) if self.total_objects else 0
        return value


class ScanManager:
    def __init__(
        self,
        authorized_root: Path,
        store: EventStore,
        analyzer: Analyzer,
        extensions: set[str] | None = None,
    ):
        self.authorized_root = authorized_root.resolve()
        self.store = store
        self.analyzer = analyzer
        self.extensions = extensions or {".exe", ".dll", ".sys", ".bin", ".ps1", ".bat", ".js"}
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def start(self, scope: str = ".", scan_type: str = "quick") -> ScanJob:
        target = confined_path(self.authorized_root, scope)
        if not target.exists():
            raise ValueError("scan scope does not exist")
        if scan_type not in {"quick", "full", "custom"}:
            raise ValueError("unsupported scan type")
        job = ScanJob(str(uuid4()), scan_type, str(target))
        with self._lock:
            self._jobs[job.scan_id] = job
        threading.Thread(target=self._run, args=(job, target), daemon=True, name=f"scan-{job.scan_id}").start()
        return job

    def _targets(self, target: Path) -> list[Path]:
        candidates = [target] if target.is_file() else list(target.rglob("*"))
        return [
            item for item in candidates
            if item.is_file() and item.suffix.lower() in self.extensions
        ]

    def _run(self, job: ScanJob, target: Path) -> None:
        try:
            job.status = "running"
            job.started_at = utc_now()
            targets = self._targets(target)
            job.total_objects = len(targets)
            for item in targets:
                if job._cancel.is_set():
                    job.status = "cancelled"
                    break
                while job._pause.is_set() and not job._cancel.is_set():
                    time.sleep(0.1)
                job.current_object = str(item)
                result = self.analyzer(str(item))
                raw_score = min(max(int(result.get("risk_score", 0)), 0), 100)
                severity = (
                    "critical" if raw_score >= 85 else "high" if raw_score >= 65 else
                    "medium" if raw_score >= 40 else "low" if raw_score >= 15 else "informational"
                )
                evidence = {
                    "verdict": result.get("verdict", "unknown"),
                    "yara_matches": result.get("yara") or [],
                    "ml_result": result.get("ml", "unknown"),
                }
                if raw_score:
                    assessment = assess_risk(
                        severity, min(raw_score, 100),
                        signature_match=bool(evidence["yara_matches"]),
                    )
                    event = SecurityEvent(
                        category="file_detection",
                        source="scan_manager",
                        file_name=item.name,
                        file_size=item.stat().st_size,
                        executable_path=str(item),
                        detection_name="Hybrid file analysis",
                        rule_id="EDR-FILE-001",
                        rule_version="1.0",
                        severity=assessment.severity,
                        confidence=min(raw_score, 100),
                        risk_score=assessment.score,
                        mitre_tactic="Impact",
                        mitre_technique="T1486",
                        evidence={**evidence, "risk_explanation": assessment.explanation},
                    )
                    self.store.add_event(event)
                    if event.severity in job.findings:
                        job.findings[event.severity] += 1
                job.processed_objects += 1
            else:
                job.status = "completed"
        except Exception as error:
            job.status = "failed"
            job.error = f"{type(error).__name__}: {error}"
        finally:
            job.current_object = None
            job.finished_at = utc_now()

    def get(self, scan_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(scan_id)
            return job.public() if job else None

    def list(self) -> list[dict]:
        with self._lock:
            return [job.public() for job in reversed(list(self._jobs.values()))]

    def control(self, scan_id: str, action: str) -> dict:
        with self._lock:
            job = self._jobs.get(scan_id)
        if job is None:
            raise KeyError(scan_id)
        if action == "pause" and job.status == "running":
            job._pause.set()
            job.status = "paused"
        elif action == "resume" and job.status == "paused":
            job._pause.clear()
            job.status = "running"
        elif action == "cancel" and job.status in {"queued", "running", "paused"}:
            job._cancel.set()
            job._pause.clear()
        else:
            raise ValueError("action is not valid for the current scan state")
        return job.public()
