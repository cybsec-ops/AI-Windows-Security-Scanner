import unittest

from core.platform.events import SecurityEvent


class SecurityEventTests(unittest.TestCase):
    def test_valid_event_round_trip(self):
        event = SecurityEvent(
            category="process",
            source="unit-test",
            severity="high",
            confidence=85,
            risk_score=72,
            pid=123,
        )
        restored = SecurityEvent.from_dict(event.to_dict())
        self.assertEqual(event, restored)

    def test_rejects_invalid_values(self):
        with self.assertRaises(ValueError):
            SecurityEvent(category="", source="sensor")
        with self.assertRaises(ValueError):
            SecurityEvent(category="network", source="sensor", destination_port=70000)
        with self.assertRaises(ValueError):
            SecurityEvent(category="network", source="sensor", confidence=101)
