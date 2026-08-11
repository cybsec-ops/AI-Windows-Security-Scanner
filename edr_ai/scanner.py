from __future__ import annotations

import hashlib
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .models import SecurityEvent, utc_now
from .pipeline import EventPipeline


class ScanManager:
    def __init__(self, pipeline: EventPipeline):
        self.pipeline = pipeline
        self._lock = threading.Lock()
        self._scans: dict[str, dict] = {}
        self._controls: dict[str, tuple[threading.Event, threading.Event]] = {}
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="edr-scan")

    def start(self, scope: Path) -> dict:
        scope = scope.resolve(strict=True)
        if not scope.is_dir():
            raise ValueError("scan scope must be a directory")
        scan_id = f"SCN-{uuid.uuid4().hex[:12].upper()}"
        pause, cancel = threading.Event(), threading.Event()
        state = {
            "scan_id": scan_id, "type": "file_metadata", "scope": str(scope),
            "status": "queued", "started_at": utc_now(), "finished_at": None,
            "processed": 0, "total": None, "progress": None, "throughput": 0,
            "current_object": "", "findings": {}, "engine": "SHA-256 + metadata",
            "error": None,
        }
        with self._lock:
            self._scans[scan_id], self._controls[scan_id] = state, (pause, cancel)
        self._executor.submit(self._run, scan_id, scope)
        return dict(state)

    def _run(self, scan_id: str, scope: Path) -> None:
        state = self._scans[scan_id]
        state["status"] = "running"
        started = time.monotonic()
        try:
            files = []
            for root, _, names in os.walk(scope):
                files.extend(Path(root) / name for name in names)
                if len(files) >= 100_000:
                    break
            state["total"] = len(files)
            for path in files:
                pause, cancel = self._controls[scan_id]
                if cancel.is_set():
                    state["status"] = "cancelled"
                    break
                while pause.is_set() and not cancel.is_set():
                    time.sleep(.1)
                state["current_object"] = str(path)
                try:
                    size = path.stat().st_size
                    digest = hashlib.sha256()
                    with path.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    self.pipeline.ingest(SecurityEvent(
                        category="scan", source="file_scanner", endpoint_id=os.environ.get("COMPUTERNAME", "local"),
                        hostname=os.environ.get("COMPUTERNAME", "local"), file_name=path.name,
                        file_size=size, hashes={"sha256": digest.hexdigest()},
                        evidence={"scan_id": scan_id, "scope": str(scope)}, raw_event_reference=str(path),
                    ).to_dict())
                except (OSError, PermissionError) as exc:
                    state["findings"]["unreadable"] = state["findings"].get("unreadable", 0) + 1
                state["processed"] += 1
                state["progress"] = round(state["processed"] / max(state["total"], 1) * 100, 1)
                state["throughput"] = round(state["processed"] / max(time.monotonic() - started, .01), 1)
            else:
                state["status"] = "completed"
        except Exception as exc:
            state["status"], state["error"] = "failed", type(exc).__name__
        finally:
            state["finished_at"] = utc_now()
            state["current_object"] = ""

    def control(self, scan_id: str, action: str) -> dict:
        if scan_id not in self._scans:
            raise ValueError("scan not found")
        pause, cancel = self._controls[scan_id]
        if action == "pause":
            pause.set()
            self._scans[scan_id]["status"] = "paused"
        elif action == "resume":
            pause.clear()
            self._scans[scan_id]["status"] = "running"
        elif action == "cancel":
            cancel.set()
        else:
            raise ValueError("invalid scan action")
        return dict(self._scans[scan_id])

    def list(self) -> list[dict]:
        with self._lock:
            return [dict(value) for value in reversed(self._scans.values())]

    def shutdown(self) -> None:
        for _, cancel in self._controls.values():
            cancel.set()
        self._executor.shutdown(wait=False, cancel_futures=True)
