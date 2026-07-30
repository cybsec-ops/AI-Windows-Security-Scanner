import unittest
from datetime import datetime, timedelta, timezone

from engine.ddos_detector import DefensiveTrafficAnalyzer, TrafficSample


class DefensiveTrafficAnalyzerTests(unittest.TestCase):
    def test_safe_distributed_syn_fixture_is_detected(self):
        analyzer = DefensiveTrafficAnalyzer(window_seconds=60)
        now = datetime.now(timezone.utc)
        for _ in range(5):
            analyzer.baselines.append(0.2)
        for index in range(120):
            analyzer.observe(
                TrafficSample(
                    timestamp=now - timedelta(seconds=index % 30),
                    source_ip=f"198.51.100.{(index % 30) + 1}",
                    destination_ip="192.0.2.10",
                    destination_port=443,
                    protocol="TCP",
                    syn=True,
                    acknowledged=False,
                    failed=True,
                )
            )
        result = analyzer.analyze(now)
        self.assertIn(result["severity"], {"high", "critical"})
        self.assertTrue(any("handshakes" in reason for reason in result["reasons"]))
        self.assertGreaterEqual(result["active_sources"], 10)

    def test_empty_window_is_informational(self):
        result = DefensiveTrafficAnalyzer().analyze()
        self.assertEqual("informational", result["severity"])
        self.assertEqual(0, result["sample_count"])
