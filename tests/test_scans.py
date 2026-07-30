import tempfile
import time
import unittest
from pathlib import Path

from core.platform.scans import ScanManager
from core.platform.storage import EventStore


class ScanManagerTests(unittest.TestCase):
    def test_real_background_scan_uses_analyzer_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "sample.exe"
            sample.write_bytes(b"safe fixture")
            with EventStore(root / "events.db") as store:
                manager = ScanManager(
                    root, store,
                    lambda _: {"risk_score": 70, "verdict": "suspicious", "yara": [], "ml": "medium_risk"},
                )
                job = manager.start("sample.exe", "custom")
                for _ in range(100):
                    status = manager.get(job.scan_id)
                    if status["status"] in {"completed", "failed"}:
                        break
                    time.sleep(0.01)
                self.assertEqual("completed", status["status"])
                events = store.list_events()
                self.assertEqual(1, len(events))
                self.assertEqual("Hybrid file analysis", events[0]["detection_name"])

    def test_scan_scope_is_confined(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with EventStore(root / "events.db") as store:
                manager = ScanManager(root, store, lambda _: {})
                with self.assertRaises(ValueError):
                    manager.start("../outside", "custom")
