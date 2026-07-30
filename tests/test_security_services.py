import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from edr_ai.audit import AuditLog
from edr_ai.detection import DetectionEngine, explainable_risk
from edr_ai.dos import DosDetector
from edr_ai.incidents import CaseManager
from edr_ai.models import SecurityEvent
from edr_ai.quarantine import QuarantineManager
from edr_ai.storage import Store
from edr_ai.threat_intel import ThreatIntel


class SecurityServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "test.db")
        self.audit = AuditLog(self.store)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_explainable_detection(self):
        event = SecurityEvent(
            category="process", source="fixture", endpoint_id="endpoint-1",
            process_name="powershell.exe", command_line="powershell -EncodedCommand ZQBjAGgAbwA=",
        )
        results = DetectionEngine().evaluate(event)
        self.assertEqual(results[0].rule_id, "EDR-PS-001")
        self.assertIn("risk_explanation", results[0].evidence)
        self.assertGreater(results[0].risk_score, 70)

    def test_risk_is_deterministic(self):
        first = explainable_risk("high", .8, 1)
        self.assertEqual(first, explainable_risk("high", .8, 1))

    def test_safe_dos_fixture(self):
        detector = DosDetector(window_seconds=60)
        detector.history.extend([.1] * 10)
        start = datetime.now(timezone.utc)
        finding = None
        for index in range(80):
            finding = detector.observe(SecurityEvent(
                category="network", source="safe-fixture", endpoint_id="test-target",
                timestamp=(start + timedelta(milliseconds=index)).isoformat(),
                source_ip=f"192.0.2.{index % 40 + 1}", destination_ip="198.51.100.10",
                destination_port=443, protocol="tcp", evidence={"tcp_flags": "SYN"},
                simulation=True,
            ))
        self.assertTrue(finding.detected)
        self.assertTrue(finding.evidence["signals"]["syn_pattern"])
        self.assertTrue(finding.evidence["signals"]["distributed_fan_in"])

    def test_intel_dedup_and_match(self):
        intel = ThreatIntel(self.store)
        result = intel.import_indicators([
            {"type": "ip", "value": "192.0.2.7", "confidence": .9, "category": "test"}
        ], "safe-test")
        self.assertEqual(result["imported"], 1)
        self.assertEqual(len(intel.match("ip", "192.0.2.7")), 1)

    def test_quarantine_requires_confirmation_and_restores(self):
        sample = self.root / "harmless.txt"
        sample.write_text("harmless fixture", encoding="utf-8")
        manager = QuarantineManager(self.root / "quarantine", self.store, self.audit)
        preview = manager.quarantine(sample, "unit test", "tester")
        self.assertEqual(preview["status"], "confirmation_required")
        result = manager.quarantine(sample, "unit test", "tester", confirmed=True)
        self.assertFalse(sample.exists())
        restored = manager.restore(result["item_id"], "tester", confirmed=True)
        self.assertEqual(restored["status"], "restored")
        self.assertTrue(sample.exists())
        self.assertTrue(self.audit.verify())


if __name__ == "__main__":
    unittest.main()
