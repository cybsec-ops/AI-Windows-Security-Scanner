import json
import tempfile
import unittest
from pathlib import Path

from edr_ai.logging_utils import JsonFormatter, redact
from edr_ai.models import SecurityEvent
from edr_ai.storage import Store


class FoundationTests(unittest.TestCase):
    def test_event_validation_and_normalization(self):
        event = SecurityEvent(
            category="network", source="fixture", endpoint_id="host-1",
            source_ip="192.0.2.5", destination_ip="2001:db8::1",
            destination_port=443, confidence=.8, risk_score=72,
            evidence={"reason": "safe fixture"},
        ).validate()
        self.assertEqual(event.destination_ip, "2001:db8::1")
        self.assertEqual(event.to_dict()["risk_score"], 72)

    def test_malformed_event_rejected(self):
        with self.assertRaises(ValueError):
            SecurityEvent(category="not-real", source="x", endpoint_id="y").validate()
        with self.assertRaises(ValueError):
            SecurityEvent(category="network", source="x", endpoint_id="y",
                          destination_ip="bad ip").validate()

    def test_store_deduplicates_and_summarizes(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "events.db")
            event = SecurityEvent(category="system", source="fixture", endpoint_id="host")
            self.assertTrue(store.add_event(event))
            self.assertFalse(store.add_event(event))
            self.assertEqual(store.summary()["events"], 1)
            self.assertEqual(len(store.events()), 1)
            store.close()

    def test_secret_redaction_and_log_injection(self):
        value = redact({"api_key": "dont-show", "message": "token=abc\nnext"})
        self.assertEqual(value["api_key"], "[REDACTED]")
        self.assertNotIn("abc", value["message"])
        self.assertNotIn("\n", value["message"])


if __name__ == "__main__":
    unittest.main()
