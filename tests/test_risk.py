import unittest

from core.platform.risk import assess_risk


class RiskScoringTests(unittest.TestCase):
    def test_score_is_explainable_and_bounded(self):
        result = assess_risk(
            "critical", 100, signature_match=True,
            threat_intel_match=True, correlated_events=20,
        )
        self.assertEqual(100, result.score)
        self.assertEqual("critical", result.severity)
        self.assertGreaterEqual(len(result.explanation), 4)

    def test_low_confidence_information_is_not_high_risk(self):
        result = assess_risk("informational", 10)
        self.assertLess(result.score, 15)
