from __future__ import annotations

import hashlib
import json
from pathlib import Path

import winreg

from core.platform.events import utc_now
from core.platform.paths import DEFAULT_LOG_DIR


class RegistryMonitor:
    """Detect changes to common startup keys; existing entries are baseline, not alerts."""

    KEYS = (
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    )

    def __init__(self, log_file: Path | None = None):
        self.log_file = log_file or DEFAULT_LOG_DIR / "registry_alerts.json"
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self._baseline = self.snapshot()

    def snapshot(self) -> dict[str, str]:
        values: dict[str, str] = {}
        for hive, path, label in self.KEYS:
            try:
                with winreg.OpenKey(hive, path) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, index)
                        except OSError:
                            break
                        values[f"{label}\\{path}\\{name}"] = str(value)
                        index += 1
            except (OSError, PermissionError):
                continue
        return values

    def check_startup_registry(self) -> list[dict]:
        current = self.snapshot()
        alerts = []
        for location, value in current.items():
            previous = self._baseline.get(location)
            if previous != value:
                alert = {
                    "timestamp": utc_now(),
                    "event": "startup_registry_changed",
                    "registry_key": location,
                    "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                    "change": "created" if previous is None else "modified",
                    "technique": "T1547.001",
                    "severity": "medium",
                }
                alerts.append(alert)
                with self.log_file.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(alert, separators=(",", ":")) + "\n")
        self._baseline = current
        return alerts

    def start(self, stop_event=None, interval=20):
        while stop_event is None or not stop_event.wait(interval):
            self.check_startup_registry()
