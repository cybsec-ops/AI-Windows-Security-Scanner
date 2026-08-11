import hashlib
import json
import logging
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from edr_ai.api import Application
from edr_ai.auth import AuthService, Principal, ROLE_PERMISSIONS
from edr_ai.audit import AuditLog
from edr_ai.config import Settings
from edr_ai.storage import Store
from edr_ai.response import ClamAvAdapter, WindowsFirewallAdapter


class HardeningTests(unittest.TestCase):
    def test_antivirus_unavailable_is_not_reported_clean(self):
        status = ClamAvAdapter(executable="").status()
        # Explicit empty paths fall back to discovery, which remains unavailable in this fixture host.
        if status.state == "Not configured":
            with tempfile.TemporaryDirectory() as directory:
                sample = Path(directory) / "harmless.txt"
                sample.write_text("harmless", encoding="utf-8")
                self.assertIsNone(ClamAvAdapter(executable="").scan(sample)["clean"])

    def test_firewall_is_preview_only_and_protects_local_addresses(self):
        adapter = WindowsFirewallAdapter(allowlist=("9.9.9.9",))
        preview = adapter.preview_block("8.8.8.8", "event-1", 30)
        self.assertEqual(preview["state"], "confirmation_required")
        self.assertFalse(preview["automatic"])
        with self.assertRaises(ValueError):
            adapter.preview_block("127.0.0.1", "event-1", 30)
        with self.assertRaises(ValueError):
            adapter.preview_block("9.9.9.9", "event-1", 30)

    def test_migration_upgrades_existing_baseline_without_event_loss(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"
            import sqlite3
            from edr_ai.migrations import _baseline
            connection = sqlite3.connect(path)
            _baseline(connection)
            connection.execute(
                """INSERT INTO events VALUES
                ('e1','fp1','2026-01-01T00:00:00Z','system','fixture','host','low',1,
                 0,NULL,NULL,'{"event_id":"e1"}')"""
            )
            connection.commit()
            connection.close()
            store = Store(path)
            self.assertEqual(store.migration_status()["current_version"], 2)
            self.assertEqual(store.query("SELECT COUNT(*) n FROM events")[0]["n"], 1)
            store.close()

    def test_rbac_matrix_is_centralized_and_viewer_cannot_mutate(self):
        viewer = Principal("1", "viewer", "viewer",
                           frozenset(ROLE_PERMISSIONS["viewer"]), "service_token")
        analyst = Principal("2", "analyst", "soc_analyst",
                            frozenset(ROLE_PERMISSIONS["soc_analyst"]), "service_token")
        self.assertTrue(viewer.permits("telemetry.read"))
        self.assertFalse(viewer.permits("alerts.manage"))
        self.assertTrue(analyst.permits("alerts.manage"))
        self.assertFalse(analyst.permits("response.approve"))

    def test_tokens_are_matched_by_hash_and_csrf_is_required_for_sessions(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "auth.db")
            audit = AuditLog(store)
            auth = AuthService(store, audit)
            now = datetime.now(timezone.utc)
            expiry = (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
            token, csrf = "deterministic-session-token", "deterministic-csrf"
            store.execute(
                """INSERT INTO users(user_id,username,role,created_at,updated_at)
                   VALUES('u1','analyst','soc_analyst',?,?)""", (now.isoformat(), now.isoformat()))
            store.execute(
                """INSERT INTO sessions(session_id,user_id,token_hash,csrf_hash,created_at,
                   expires_at,last_seen_at) VALUES('s1','u1',?,?,?,?,?)""",
                (hashlib.sha256(token.encode()).hexdigest(), hashlib.sha256(csrf.encode()).hexdigest(),
                 now.isoformat(), expiry, now.isoformat()))
            principal = auth.authenticate(token)
            self.assertIsNotNone(principal)
            self.assertTrue(auth.csrf_valid(principal, csrf))
            self.assertFalse(auth.csrf_valid(principal, "wrong"))
            self.assertNotIn(token, json.dumps([dict(x) for x in store.query("SELECT * FROM sessions")]))
            store.close()

    def test_security_headers_and_evidence_backed_states(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "gui").mkdir()
            (root / "gui/index.html").write_text("ok", encoding="utf-8")
            settings = Settings(root, root / "data", root / "data/logs",
                                root / "data/quarantine", "127.0.0.1", 0, False, None, 30)
            settings.ensure_directories()
            app = Application(settings, logging.getLogger("hardening-api"))
            server = ThreadingHTTPServer(("127.0.0.1", 0), app.handler())
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                with urllib.request.urlopen(base + "/api/health") as response:
                    body = json.load(response)
                    self.assertEqual(response.headers["X-Frame-Options"], "DENY")
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                    self.assertEqual(body["status"], "Configured and verified")
                with urllib.request.urlopen(base + "/api/integrations") as response:
                    states = {x["state"] for x in json.load(response)["items"]}
                    self.assertEqual(states, {"Not configured"})
            finally:
                server.shutdown()
                server.server_close()
                app.scans.shutdown()
                app.store.close()


if __name__ == "__main__":
    unittest.main()
