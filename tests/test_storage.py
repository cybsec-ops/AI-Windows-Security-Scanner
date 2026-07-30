import tempfile
import unittest
from pathlib import Path

from core.platform.events import SecurityEvent
from core.platform.storage import EventStore


class EventStoreTests(unittest.TestCase):
    def test_deduplication_filtering_and_overview(self):
        with tempfile.TemporaryDirectory() as directory:
            with EventStore(Path(directory) / "events.db") as store:
                event = SecurityEvent(
                    category="file", source="test", severity="medium",
                    confidence=50, risk_score=42, endpoint_id="host-1",
                )
                self.assertTrue(store.add_event(event))
                self.assertFalse(store.add_event(event))
                self.assertEqual(1, len(store.list_events(severity="medium")))
                self.assertEqual([], store.list_events(severity="critical"))
                self.assertEqual(1, store.overview()["active_endpoints"])

    def test_simulation_is_excluded_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            with EventStore(Path(directory) / "events.db") as store:
                store.add_event(SecurityEvent(category="demo", source="fixture", simulation=True))
                self.assertEqual([], store.list_events())
                self.assertEqual(1, len(store.list_events(include_simulation=True)))
