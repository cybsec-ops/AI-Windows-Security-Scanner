import unittest

from core.platform.redaction import redact


class RedactionTests(unittest.TestCase):
    def test_nested_secrets_and_log_injection_are_redacted(self):
        value = {
            "api_key": "secret-value",
            "nested": {"Authorization": "Bearer abc.def", "message": "line1\nline2"},
        }
        result = redact(value)
        self.assertEqual("[REDACTED]", result["api_key"])
        self.assertEqual("[REDACTED]", result["nested"]["Authorization"])
        self.assertEqual("line1\\nline2", result["nested"]["message"])
