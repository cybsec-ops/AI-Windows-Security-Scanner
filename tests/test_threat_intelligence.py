import unittest

from engine.threat_intelligence import Indicator, IndicatorCache, normalize_indicator


class ThreatIntelligenceTests(unittest.TestCase):
    def test_normalizes_and_deduplicates_indicators(self):
        cache = IndicatorCache()
        low = Indicator("domain", "Example.COM.", "manual", confidence=25)
        high = Indicator("domain", "example.com", "feed", confidence=80)
        self.assertTrue(cache.add(low))
        self.assertTrue(cache.add(high))
        self.assertEqual(80, cache.match("domain", "EXAMPLE.COM").confidence)

    def test_rejects_malformed_indicators(self):
        for kind, value in (("ip", "999.1.1.1"), ("url", "javascript:alert(1)"), ("sha256", "abc")):
            with self.subTest(kind=kind):
                with self.assertRaises(ValueError):
                    normalize_indicator(kind, value)
