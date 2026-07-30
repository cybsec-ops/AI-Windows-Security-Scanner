from __future__ import annotations

import threading
import time

from agent.file_monitor import FileMonitor
from agent.process_monitor import ProcessMonitor
from agent.persistence_monitor import PersistenceMonitor
from agent.registry_monitor import RegistryMonitor
from agent.telemetry_collector import TelemetryCollector


class EDRAgent:
    def __init__(self, watch_path: str = "dataset"):
        self.telemetry = TelemetryCollector()
        self.process_monitor = ProcessMonitor()
        self.file_monitor = FileMonitor(watch_path)
        self.registry_monitor = RegistryMonitor()
        self.persistence_monitor = PersistenceMonitor()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self, *, block: bool = True) -> None:
        if self._threads:
            return
        workers = (
            self.telemetry.start,
            self.process_monitor.start,
            self.file_monitor.start,
            self.registry_monitor.start,
            self._run_persistence,
        )
        self._threads = [
            threading.Thread(target=worker, kwargs={"stop_event": self._stop}, daemon=True)
            for worker in workers
        ]
        for thread in self._threads:
            thread.start()
        if block:
            try:
                while not self._stop.wait(1):
                    pass
            except KeyboardInterrupt:
                self.stop()

    def _run_persistence(self, stop_event) -> None:
        while not stop_event.wait(30):
            self.persistence_monitor.run_all()

    def stop(self) -> None:
        self._stop.set()
        self.file_monitor.stop()
        for thread in self._threads:
            thread.join(timeout=3)
        self._threads.clear()
