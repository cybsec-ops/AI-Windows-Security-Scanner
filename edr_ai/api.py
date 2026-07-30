from __future__ import annotations

import csv
import hmac
import io
import json
import mimetypes
import os
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .audit import AuditLog
from .config import Settings
from .incidents import CaseManager
from .models import SEVERITIES, SecurityEvent
from .pipeline import EventPipeline
from .quarantine import QuarantineManager
from .scanner import ScanManager
from .storage import Store


class Application:
    def __init__(self, settings: Settings, logger):
        self.settings, self.logger = settings, logger
        self.store = Store(settings.data_dir / "edr.db")
        self.audit = AuditLog(self.store)
        self.cases = CaseManager(self.store, self.audit)
        self.pipeline = EventPipeline(self.store, self.cases, logger)
        self.scans = ScanManager(self.pipeline)
        self.quarantine = QuarantineManager(settings.quarantine_dir, self.store, self.audit)
        self.web_root = settings.base_dir / "gui"

    def handler(self):
        app = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "EDR-AI/2"

            def finish(self):
                try:
                    super().finish()
                finally:
                    app.store.close()

            def log_message(self, fmt, *args):
                app.logger.info(fmt % args, extra={"operation": "http", "result": "complete"})

            def _authorized(self, write=False) -> bool:
                token = app.settings.api_token
                if token:
                    supplied = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
                    if not hmac.compare_digest(supplied, token):
                        self._json({"error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
                        return False
                if write and self.client_address[0] not in {"127.0.0.1", "::1"} and not token:
                    self._json({"error": "authentication required"}, HTTPStatus.UNAUTHORIZED)
                    return False
                return True

            def _json(self, body, status=HTTPStatus.OK):
                raw = json.dumps(body, default=str).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'")
                self.end_headers()
                self.wfile.write(raw)

            def _body(self):
                length = int(self.headers.get("Content-Length", 0))
                if length > 1024 * 1024:
                    raise ValueError("request body too large")
                return json.loads(self.rfile.read(length) or b"{}")

            def do_GET(self):
                parsed, query = urlparse(self.path), parse_qs(urlparse(self.path).query)
                if parsed.path == "/api/health":
                    return self._json({"status": "healthy", "database": "available",
                                       "detection_engine": "available",
                                       "simulation_mode": app.settings.simulation_mode})
                if parsed.path.startswith("/api/") and not self._authorized():
                    return
                if parsed.path == "/api/summary":
                    return self._json(app.store.summary())
                if parsed.path == "/api/events":
                    return self._json({"items": app.store.events(
                        query.get("limit", [100])[0], query.get("severity", [None])[0],
                        query.get("category", [None])[0], query.get("endpoint", [None])[0])})
                if parsed.path == "/api/alerts":
                    return self._json({"items": [dict(row) for row in app.store.query(
                        "SELECT * FROM alerts ORDER BY created_at DESC LIMIT 500")]})
                if parsed.path == "/api/incidents":
                    return self._json({"items": [dict(row) for row in app.store.query(
                        "SELECT * FROM incidents ORDER BY created_at DESC LIMIT 500")]})
                if parsed.path == "/api/mitre":
                    rows = app.store.query(
                        """SELECT json_extract(data,'$.mitre_tactic') tactic,
                        json_extract(data,'$.mitre_technique') technique, COUNT(*) event_count,
                        MAX(risk_score) risk, AVG(json_extract(data,'$.confidence')) confidence,
                        COUNT(DISTINCT endpoint_id) endpoints, MIN(timestamp) first_seen,
                        MAX(timestamp) last_seen FROM events
                        WHERE json_extract(data,'$.mitre_technique') != '' GROUP BY tactic,technique"""
                    )
                    return self._json({"items": [dict(row) for row in rows]})
                if parsed.path == "/api/dos":
                    return self._json({"findings": list(app.pipeline.recent_dos)})
                if parsed.path == "/api/scans":
                    return self._json({"items": app.scans.list()})
                if parsed.path == "/api/logs/export":
                    events = app.store.events(min(int(query.get("limit", [1000])[0]), 1000))
                    return self._export(events, query.get("format", ["json"])[0])
                if parsed.path == "/" or parsed.path.startswith("/assets/"):
                    relative = "index.html" if parsed.path == "/" else parsed.path.removeprefix("/")
                    return self._static(relative)
                self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

            def do_POST(self):
                if not self._authorized(write=True):
                    return
                try:
                    body, path = self._body(), urlparse(self.path).path
                    if path == "/api/events":
                        return self._json(app.pipeline.ingest(body), HTTPStatus.ACCEPTED)
                    if path == "/api/simulation/events":
                        if not app.settings.simulation_mode:
                            return self._json({"error": "simulation mode is disabled"}, HTTPStatus.FORBIDDEN)
                        body.update({"simulation": True, "source": "simulation"})
                        return self._json(app.pipeline.ingest(body), HTTPStatus.ACCEPTED)
                    if path == "/api/incidents":
                        incident = app.cases.create_incident(
                            body["title"], body["alert_ids"], body["severity"], body.get("actor", "local-analyst"))
                        return self._json({"incident_id": incident}, HTTPStatus.CREATED)
                    if path.startswith("/api/alerts/"):
                        alert_id = path.split("/")[3]
                        app.cases.update_alert(alert_id, body["status"], body.get("actor", "local-analyst"),
                                               body.get("note", ""))
                        return self._json({"updated": alert_id})
                    if path == "/api/scans":
                        scope = Path(body.get("scope", str(app.settings.base_dir)))
                        if app.settings.base_dir not in scope.resolve().parents and scope.resolve() != app.settings.base_dir:
                            raise ValueError("scan scope must remain within the authorized project directory")
                        return self._json(app.scans.start(scope), HTTPStatus.ACCEPTED)
                    if path.startswith("/api/scans/"):
                        parts = path.split("/")
                        return self._json(app.scans.control(parts[3], body["action"]))
                    return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
                except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                    return self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

            def _static(self, relative):
                root = app.web_root.resolve()
                target = (root / relative).resolve()
                if target != root and root not in target.parents:
                    return self._json({"error": "invalid path"}, HTTPStatus.BAD_REQUEST)
                if not target.is_file():
                    return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
                data = target.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", mimetypes.guess_type(target)[0] or "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)

            def _export(self, events, kind):
                if kind == "csv":
                    stream = io.StringIO()
                    fields = ["event_id", "timestamp", "category", "source", "endpoint_id",
                              "severity", "risk_score", "rule_id", "incident_id"]
                    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(events)
                    data, content_type = stream.getvalue().encode(), "text/csv"
                else:
                    data, content_type = json.dumps(events).encode(), "application/json"
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Disposition", f"attachment; filename=security-events.{kind}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Handler

    def serve(self):
        server = ThreadingHTTPServer((self.settings.host, self.settings.port), self.handler())
        self.logger.info("EDR-AI listening on http://%s:%s", self.settings.host, self.settings.port)
        try:
            server.serve_forever(poll_interval=.5)
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            self.store.close()
