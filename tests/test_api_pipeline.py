import json
import logging
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from edr_ai.api import Application
from edr_ai.config import Settings


class ApiPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        (root / "gui" / "assets").mkdir(parents=True)
        (root / "gui" / "index.html").write_text("ok", encoding="utf-8")
        self.settings = Settings(root, root / "data", root / "data/logs",
                                 root / "data/quarantine", "127.0.0.1", 0, False, None, 30)
        self.settings.ensure_directories()
        self.app = Application(self.settings, logging.getLogger("test-api"))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.app.handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.app.store.close()
        self.temp.cleanup()

    def request(self, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as response:
            return response.status, json.load(response)

    def test_health_and_real_event_pipeline(self):
        status, health = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertFalse(health["simulation_mode"])
        payload = {
            "category": "process", "source": "unit-test-collector",
            "endpoint_id": "safe-endpoint", "process_name": "powershell.exe",
            "command_line": "powershell -EncodedCommand ZQBjAGgAbwA=",
        }
        status, result = self.request("/api/events", payload)
        self.assertEqual(status, 202)
        self.assertEqual(len(result["alerts"]), 1)
        _, summary = self.request("/api/summary")
        self.assertEqual(summary["genuine_events"], 1)
        self.assertEqual(summary["open_alerts"], 1)

    def test_simulation_endpoint_disabled(self):
        payload = {"category": "system", "endpoint_id": "simulation-host"}
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.request("/api/simulation/events", payload)
        self.assertEqual(caught.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
