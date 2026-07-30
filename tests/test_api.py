import tempfile
import unittest
from pathlib import Path

from gui.dashboard.backend.app import create_app


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        (root / "scope").mkdir()
        self.app = create_app({
            "TESTING": True,
            "API_TOKEN": "test-token",
            "DATA_DIR": str(root / "data"),
            "AUDIT_LOG": str(root / "audit.jsonl"),
            "AUTHORIZED_SCAN_ROOT": str(root / "scope"),
            "FILE_ANALYZER": lambda _: {"risk_score": 0, "verdict": "benign"},
            "QUARANTINE_DIR": str(root / "quarantine"),
            "RESTORE_ROOT": str(root / "scope"),
        })
        self.client = self.app.test_client()
        self.headers = {"X-EDR-Token": "test-token"}

    def tearDown(self):
        self.app.extensions["event_store"].close()
        self.temp.cleanup()

    def test_health_is_public_but_soc_data_requires_authentication(self):
        self.assertEqual(200, self.client.get("/api/health").status_code)
        self.assertEqual(401, self.client.get("/api/overview").status_code)
        self.assertEqual(200, self.client.get("/api/overview", headers=self.headers).status_code)

    def test_scan_requires_post_and_returns_real_job(self):
        self.assertEqual(404, self.client.get("/scan", headers=self.headers).status_code)
        response = self.client.post(
            "/api/scans", headers=self.headers,
            json={"scope": ".", "scan_type": "quick"},
        )
        self.assertEqual(202, response.status_code)
        self.assertIn("scan_id", response.get_json())

    def test_indicator_input_is_validated(self):
        invalid = self.client.post(
            "/api/threat-intelligence/indicators",
            headers=self.headers,
            json={"indicator_type": "ip", "value": "not-an-ip"},
        )
        self.assertEqual(400, invalid.status_code)

    def test_viewer_cannot_start_scan(self):
        self.app.config["VIEWER_TOKEN"] = "viewer-token"
        response = self.client.post(
            "/api/scans", headers={"X-EDR-Token": "viewer-token"},
            json={"scope": ".", "scan_type": "quick"},
        )
        self.assertEqual(403, response.status_code)
