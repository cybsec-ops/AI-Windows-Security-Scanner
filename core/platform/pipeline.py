from __future__ import annotations

import queue
import threading
from collections.abc import Callable

from .events import SecurityEvent
from .storage import EventStore


Processor = Callable[[SecurityEvent], SecurityEvent]


class EventPipeline:
    def __init__(self, store: EventStore, processors: list[Processor] | None = None, max_queue: int = 5000):
        self.store = store
        self.processors = processors or []
        self.queue: queue.Queue[SecurityEvent | None] = queue.Queue(maxsize=max_queue)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.processed = 0
        self.errors = 0

    def submit(self, event: SecurityEvent, timeout: float = 0.2) -> bool:
        try:
            self.queue.put(event, timeout=timeout)
            return True
        except queue.Full:
            return False

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="event-pipeline", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            event = self.queue.get()
            if event is None:
                self.queue.task_done()
                break
            try:
                for processor in self.processors:
                    event = processor(event)
                self.store.add_event(event)
                self.processed += 1
            except Exception:
                self.errors += 1
            finally:
                self.queue.task_done()

    def stop(self, timeout: float = 5) -> None:
        self._stop.set()
        self.queue.put(None)
        if self._thread:
            self._thread.join(timeout=timeout)

    def health(self) -> dict:
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "queued": self.queue.qsize(),
            "processed": self.processed,
            "errors": self.errors,
        }
