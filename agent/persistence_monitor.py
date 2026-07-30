from __future__ import annotations

import hashlib
import json
import subprocess
import winreg
from pathlib import Path

from core.platform.events import utc_now
from core.platform.paths import DEFAULT_LOG_DIR


class PersistenceMonitor:
    """Change-based persistence monitoring with bounded, shell-free commands."""

    def __init__(self, log_file: Path | None = None):
        self.log_file = log_file or DEFAULT_LOG_DIR / "persistence_alerts.json"
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.registry_keys = (
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        )
        self._baseline = self._snapshot()

    @staticmethod
    def _command_digest(arguments: list[str]) -> str | None:
        try:
            result = subprocess.run(
                arguments, capture_output=True, text=True, timeout=15,
                check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return hashlib.sha256(result.stdout.encode("utf-8", errors="replace")).hexdigest()

    def _registry_snapshot(self) -> dict[str, str]:
        result = {}
        for path in self.registry_keys:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, index)
                        except OSError:
                            break
                        result[f"{path}\\{name}"] = hashlib.sha256(
                            str(value).encode("utf-8")
                        ).hexdigest()
                        index += 1
            except (OSError, PermissionError):
                continue
        return result

    def _snapshot(self) -> dict:
        return {
            "registry": self._registry_snapshot(),
            "services": self._command_digest(["sc.exe", "query", "type=", "service", "state=", "all"]),
            "scheduled_tasks": self._command_digest(["schtasks.exe", "/query", "/fo", "CSV"]),
        }

    def run_all(self) -> list[dict]:
        current = self._snapshot()
        alerts = []
        for category in ("services", "scheduled_tasks"):
            if self._baseline.get(category) and current.get(category) != self._baseline[category]:
                alerts.append({
                    "timestamp": utc_now(),
                    "type": f"{category}_configuration_changed",
                    "technique": "T1543" if category == "services" else "T1053",
                    "severity": "medium",
                })
        previous_registry = self._baseline["registry"]
        for location, digest in current["registry"].items():
            if previous_registry.get(location) != digest:
                alerts.append({
                    "timestamp": utc_now(),
                    "type": "registry_persistence_changed",
                    "location": location,
                    "value_sha256": digest,
                    "technique": "T1547.001",
                    "severity": "medium",
                })
        if alerts:
            with self.log_file.open("a", encoding="utf-8") as stream:
                for alert in alerts:
                    stream.write(json.dumps(alert, separators=(",", ":")) + "\n")
        self._baseline = current
        return alerts
