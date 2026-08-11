from __future__ import annotations

import csv
import hmac
import io
import json
import mimetypes
import secrets
import ssl
import threading
import time
import uuid
from collections import defaultdict, deque
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .audit import AuditLog
from .auth import ALL_PERMISSIONS, AuthService, Principal
from .config import Settings
from .incidents import CaseManager
from .models import SecurityEvent
from .pipeline import EventPipeline
from .quarantine import QuarantineManager
from .scanner import ScanManager
from .storage import Store


class RateLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def allow(self, client: str, bucket: str, limit: int, window: int = 60) -> bool:
        now = time.monotonic()
        key = (client, bucket)
        with self._lock:
            entries = self._requests[key]
            while entries and entries[0] <= now - window:
                entries.popleft()
            if len(entries) >= limit:
                return False
            entries.append(now)
            return True


READ_PERMISSIONS = {
    "/api/summary": "telemetry.read", "/api/events": "telemetry.read",
    "/api/alerts": "telemetry.read", "/api/incidents": "telemetry.read",
    "/api/mitre": "telemetry.read", "/api/dos": "telemetry.read",
    "/api/scans": "telemetry.read", "/api/endpoints": "telemetry.read",
    "/api/network": "telemetry.read", "/api/threat-intelligence": "telemetry.read",
    "/api/quarantine": "evidence.read", "/api/audit": "audit.read",
    "/api/reports": "reports.read", "/api/system/status": "telemetry.read",
    "/api/integrations": "telemetry.read", "/api/users": "users.manage",
    "/api/migrations": "settings.manage", "/api/me": "telemetry.read",
    "/api/logs/export": "reports.read",
}


class Application:
    def __init__(self, settings: Settings, logger):
        self.settings, self.logger = settings, logger
        self.store = Store(settings.data_dir / "edr.db")
        self.audit = AuditLog(self.store)
        self.auth = AuthService(self.store, self.audit, settings.session_seconds)
        self.cases = CaseManager(self.store, self.audit)
        self.pipeline = EventPipeline(self.store, self.cases, logger)
        self.scans = ScanManager(self.pipeline)
        self.quarantine = QuarantineManager(settings.quarantine_dir, self.store, self.audit)
        self.web_root = settings.base_dir / "gui"
        self.rate_limiter = RateLimiter()

    def _bootstrap_mode(self) -> bool:
        return not bool(self.store.query("SELECT 1 FROM users LIMIT 1"))

    def handler(self):
        app = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "EDR-AI/3"
            sys_version = ""
            _correlation_id = ""

            def finish(self):
                try:
                    super().finish()
                finally:
                    app.store.close()

            def log_message(self, fmt, *args):
                app.logger.info(fmt % args, extra={
                    "operation": "http", "result": "complete",
                    "correlation_id": self._correlation_id,
                })

            def _client_ip(self) -> str:
                # Forwarded headers are deliberately ignored until a trusted-proxy list exists.
                return self.client_address[0]

            def _cookies(self) -> SimpleCookie:
                cookie = SimpleCookie()
                cookie.load(self.headers.get("Cookie", ""))
                return cookie

            def _token(self) -> tuple[str, str]:
                supplied = self.headers.get("Authorization", "")
                if supplied.startswith("Bearer "):
                    return supplied.removeprefix("Bearer ").strip(), "bearer"
                cookie = self._cookies().get("edr_session")
                return (cookie.value, "cookie") if cookie else ("", "")

            def _principal(self) -> tuple[Principal | None, str]:
                token, source = self._token()
                principal = app.auth.authenticate(token)
                if principal:
                    return principal, source
                # Compatibility bridge for an explicitly configured legacy token.
                if app.settings.api_token and token and hmac.compare_digest(token, app.settings.api_token):
                    return Principal("legacy-token", "legacy-service", "service_account",
                                     frozenset(ALL_PERMISSIONS), "service_token"), "bearer"
                # Local bootstrap mode is closed permanently after the first user is created.
                if app._bootstrap_mode() and self._client_ip() in {"127.0.0.1", "::1"}:
                    return Principal("bootstrap", "local-bootstrap", "administrator",
                                     frozenset(ALL_PERMISSIONS), "bootstrap"), "bootstrap"
                return None, source

            def _authorize(self, permission: str, mutation: bool = False) -> Principal | None:
                principal, source = self._principal()
                if not principal:
                    self._error("authentication_required", "Authentication is required",
                                HTTPStatus.UNAUTHORIZED)
                    return None
                if not principal.permits(permission):
                    self._error("forbidden", "Permission denied", HTTPStatus.FORBIDDEN)
                    return None
                if mutation and source == "cookie" and not app.auth.csrf_valid(
                    principal, self.headers.get("X-CSRF-Token", "")
                ):
                    self._error("csrf_rejected", "A valid CSRF token is required",
                                HTTPStatus.FORBIDDEN)
                    return None
                return principal

            def _headers(self, content_type: str, length: int, cache: str = "no-store") -> None:
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(length))
                self.send_header("Cache-Control", cache)
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; style-src 'self'; script-src 'self'; "
                                 "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
                                 "frame-ancestors 'none'; form-action 'self'")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Permissions-Policy",
                                 "camera=(), microphone=(), geolocation=(), usb=()")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cross-Origin-Resource-Policy", "same-origin")
                self.send_header("X-Correlation-ID", self._correlation_id)
                origin = self.headers.get("Origin")
                if origin and origin in app.settings.cors_origins:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                    self.send_header("Access-Control-Allow-Credentials", "true")

            def _json(self, body, status=HTTPStatus.OK, cookies: list[str] | None = None):
                raw = json.dumps(body, default=str, separators=(",", ":")).encode()
                self.send_response(status)
                self._headers("application/json; charset=utf-8", len(raw))
                for cookie in cookies or []:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()
                self.wfile.write(raw)

            def _error(self, code: str, message: str, status: HTTPStatus,
                       fields: dict | None = None):
                return self._json({
                    "error": {"code": code, "message": message, "fields": fields or {}},
                    "correlation_id": self._correlation_id,
                }, status)

            def _body(self) -> dict:
                content_type = self.headers.get("Content-Type", "").split(";")[0].strip()
                if content_type != "application/json":
                    raise ValueError("Content-Type must be application/json")
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc:
                    raise ValueError("invalid Content-Length") from exc
                if length < 0 or length > app.settings.max_request_bytes:
                    raise ValueError("request body too large")
                value = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(value, dict):
                    raise ValueError("JSON body must be an object")
                return value

            def _begin(self, bucket="api", limit=240) -> bool:
                supplied = self.headers.get("X-Correlation-ID", "")
                self._correlation_id = supplied if (
                    8 <= len(supplied) <= 100 and supplied.replace("-", "").isalnum()
                ) else str(uuid.uuid4())
                if not app.rate_limiter.allow(self._client_ip(), bucket, limit):
                    self._error("rate_limited", "Request rate limit exceeded",
                                HTTPStatus.TOO_MANY_REQUESTS)
                    return False
                return True

            def do_OPTIONS(self):
                if not self._begin():
                    return
                origin = self.headers.get("Origin")
                if not origin or origin not in app.settings.cors_origins:
                    return self._error("cors_denied", "Origin is not allowed", HTTPStatus.FORBIDDEN)
                self.send_response(HTTPStatus.NO_CONTENT)
                self._headers("text/plain", 0)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
                self.send_header("Access-Control-Allow-Headers",
                                 "Authorization, Content-Type, X-CSRF-Token, X-Correlation-ID")
                self.end_headers()

            def do_GET(self):
                if not self._begin():
                    return
                parsed = urlparse(self.path)
                path, query = parsed.path, parse_qs(parsed.query)
                if path == "/api/health":
                    return self._json({
                        "status": "Configured and verified",
                        "evidence": {"database_query": bool(app.store.query("SELECT 1"))},
                        "simulation_mode": app.settings.simulation_mode,
                    })
                if path == "/" or path.startswith("/assets/"):
                    relative = "index.html" if path == "/" else path.removeprefix("/")
                    return self._static(relative)
                permission = READ_PERMISSIONS.get(path)
                if not permission:
                    return self._error("not_found", "Resource not found", HTTPStatus.NOT_FOUND)
                principal = self._authorize(permission)
                if not principal:
                    return
                if path == "/api/me":
                    return self._json({"username": principal.username, "role": principal.role,
                                       "permissions": sorted(principal.permissions),
                                       "bootstrap_mode": principal.auth_type == "bootstrap"})
                if path == "/api/summary":
                    return self._json(app.store.summary())
                if path == "/api/events":
                    return self._json({"items": app.store.events(
                        query.get("limit", [100])[0], query.get("severity", [None])[0],
                        query.get("category", [None])[0], query.get("endpoint", [None])[0])})
                if path == "/api/alerts":
                    return self._rows("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 500")
                if path == "/api/incidents":
                    return self._rows("SELECT * FROM incidents ORDER BY created_at DESC LIMIT 500")
                if path == "/api/mitre":
                    return self._rows(
                        """SELECT json_extract(data,'$.mitre_tactic') tactic,
                        json_extract(data,'$.mitre_technique') technique, COUNT(*) event_count,
                        MAX(risk_score) risk, AVG(json_extract(data,'$.confidence')) confidence,
                        COUNT(DISTINCT endpoint_id) endpoints, MIN(timestamp) first_seen,
                        MAX(timestamp) last_seen FROM events
                        WHERE COALESCE(json_extract(data,'$.mitre_technique'),'') != ''
                        GROUP BY tactic,technique""")
                if path == "/api/dos":
                    return self._json({"items": list(app.pipeline.recent_dos)})
                if path == "/api/scans":
                    return self._json({"items": app.scans.list()})
                if path == "/api/endpoints":
                    return self._rows(
                        """SELECT endpoint_id,MAX(timestamp) last_seen,COUNT(*) event_count,
                        MAX(risk_score) max_risk,COUNT(DISTINCT source) source_count
                        FROM events GROUP BY endpoint_id ORDER BY last_seen DESC LIMIT 500""")
                if path == "/api/network":
                    return self._rows(
                        """SELECT endpoint_id,json_extract(data,'$.source_ip') source_ip,
                        json_extract(data,'$.destination_ip') destination_ip,
                        json_extract(data,'$.destination_port') destination_port,
                        json_extract(data,'$.protocol') protocol,timestamp,severity,risk_score,event_id
                        FROM events WHERE category IN ('network','dns','http')
                        ORDER BY timestamp DESC LIMIT 500""")
                if path == "/api/threat-intelligence":
                    return self._rows(
                        """SELECT indicator_type,value,provider,confidence,category,last_seen,
                        expires_at,tlp,tags,imported_at FROM indicators
                        ORDER BY imported_at DESC LIMIT 500""")
                if path == "/api/quarantine":
                    return self._rows(
                        """SELECT item_id,original_path,sha256,size,reason,created_at,restored_at,status
                        FROM quarantine ORDER BY created_at DESC LIMIT 500""")
                if path == "/api/users":
                    return self._json({"items": app.auth.list_users()})
                if path == "/api/audit":
                    return self._rows(
                        """SELECT sequence,timestamp,actor,operation,target,result,record_hash
                        FROM audit ORDER BY sequence DESC LIMIT 500""")
                if path == "/api/migrations":
                    return self._json(app.store.migration_status())
                if path == "/api/integrations":
                    return self._json({"items": self._integration_status()})
                if path == "/api/system/status":
                    return self._json(self._system_status())
                if path == "/api/reports":
                    return self._json({"summary": app.store.summary(),
                                       "generated_at": __import__("edr_ai.models", fromlist=["utc_now"]).utc_now(),
                                       "source": "stored telemetry"})
                if path == "/api/logs/export":
                    events = app.store.events(min(int(query.get("limit", [1000])[0]), 1000))
                    return self._export(events, query.get("format", ["json"])[0])

            def do_POST(self):
                if not self._begin("login" if self.path == "/api/auth/login" else "mutation",
                                   10 if self.path == "/api/auth/login" else 120):
                    return
                path = urlparse(self.path).path
                try:
                    body = self._body()
                    if path == "/api/auth/login":
                        result = app.auth.login(
                            str(body.get("username", "")), str(body.get("password", "")),
                            self._client_ip(), self.headers.get("User-Agent", "")
                        )
                        secure = "; Secure" if app.settings.secure_cookies else ""
                        session_cookie = (
                            f"edr_session={result.pop('session_token')}; Path=/; HttpOnly; "
                            f"SameSite=Strict; Max-Age={app.settings.session_seconds}{secure}"
                        )
                        return self._json(result, cookies=[session_cookie])
                    permission = {
                        "/api/auth/logout": "telemetry.read", "/api/events": "ioc.manage",
                        "/api/simulation/events": "settings.manage",
                        "/api/incidents": "incidents.manage", "/api/scans": "scans.run",
                    }.get(path)
                    if path.startswith("/api/alerts/"):
                        permission = "alerts.manage"
                    if path.startswith("/api/scans/"):
                        permission = "scans.run"
                    if not permission:
                        return self._error("not_found", "Resource not found", HTTPStatus.NOT_FOUND)
                    principal = self._authorize(permission, mutation=True)
                    if not principal:
                        return
                    if path == "/api/auth/logout":
                        token, _ = self._token()
                        app.auth.logout(token, principal)
                        return self._json({"status": "revoked"}, cookies=[
                            "edr_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
                        ])
                    if path == "/api/events":
                        result = app.pipeline.ingest(body)
                        app.audit.record(principal.subject, "event_ingest", result["event_id"], "success")
                        return self._json(result, HTTPStatus.ACCEPTED)
                    if path == "/api/simulation/events":
                        if not app.settings.simulation_mode:
                            return self._error("simulation_disabled", "Simulation mode is disabled",
                                               HTTPStatus.FORBIDDEN)
                        body.update({"simulation": True, "source": "simulation"})
                        return self._json(app.pipeline.ingest(body), HTTPStatus.ACCEPTED)
                    if path == "/api/incidents":
                        incident = app.cases.create_incident(
                            body["title"], body["alert_ids"], body["severity"], principal.username)
                        return self._json({"incident_id": incident}, HTTPStatus.CREATED)
                    if path.startswith("/api/alerts/"):
                        alert_id = path.split("/")[3]
                        app.cases.update_alert(alert_id, body["status"], principal.username,
                                               body.get("note", ""))
                        return self._json({"updated": alert_id})
                    if path == "/api/scans":
                        scope = Path(body.get("scope", str(app.settings.base_dir))).resolve()
                        if app.settings.base_dir not in scope.parents and scope != app.settings.base_dir:
                            raise ValueError("scan scope must remain within the authorized project directory")
                        result = app.scans.start(scope)
                        app.audit.record(principal.subject, "scan_start", result["scan_id"], "success",
                                         {"scope": str(scope)})
                        return self._json(result, HTTPStatus.ACCEPTED)
                    if path.startswith("/api/scans/"):
                        result = app.scans.control(path.split("/")[3], body["action"])
                        app.audit.record(principal.subject, "scan_control", result["scan_id"], "success",
                                         {"action": body["action"]})
                        return self._json(result)
                except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                    return self._error("validation_error", str(exc), HTTPStatus.BAD_REQUEST)
                except RuntimeError as exc:
                    return self._error("capability_unavailable", str(exc),
                                       HTTPStatus.SERVICE_UNAVAILABLE)

            def _rows(self, sql: str, params=()):
                return self._json({"items": [dict(row) for row in app.store.query(sql, params)]})

            def _integration_status(self) -> list[dict]:
                saved = {row["provider"]: dict(row) for row in app.store.query(
                    "SELECT * FROM integration_state"
                )}
                providers = ("taxii", "misp", "opencti", "generic_feed", "remote_sandbox",
                             "audit_anchor", "oidc")
                return [
                    saved.get(name, {
                        "provider": name, "state": "Not configured", "enabled": 0,
                        "configured": 0, "last_checked_at": None, "last_success_at": None,
                        "detail": "Provider is disabled and no external request was made.",
                    }) for name in providers
                ]

            def _system_status(self) -> dict:
                return {
                    "database": {"state": "Configured and verified",
                                 "evidence": app.store.migration_status()},
                    "audit_chain": {"state": "Configured and verified" if app.audit.verify() else "Degraded",
                                    "evidence": {"local_hash_chain_valid": app.audit.verify(),
                                                 "externally_anchored": False}},
                    "password_authentication": {
                        "state": "Configured and verified" if app.auth.password_auth_available else "Degraded",
                        "detail": "Argon2id available" if app.auth.password_auth_available
                                  else "Argon2id dependency is unavailable"},
                    "quarantine_encryption": {
                        "state": "Degraded",
                        "detail": "Legacy plaintext quarantine remains; do not use for sensitive samples"},
                    "sysmon": {"state": "Not configured",
                               "detail": "Validation has not been run in this process"},
                    "worm": {"state": "Not configured",
                             "detail": "No externally verified immutable sink"},
                }

            def _static(self, relative):
                root = app.web_root.resolve()
                target = (root / relative).resolve()
                if target != root and root not in target.parents:
                    return self._error("invalid_path", "Invalid static path", HTTPStatus.BAD_REQUEST)
                if not target.is_file():
                    return self._error("not_found", "Resource not found", HTTPStatus.NOT_FOUND)
                data = target.read_bytes()
                self.send_response(HTTPStatus.OK)
                cache = "public, max-age=300" if relative.startswith("assets/") else "no-store"
                self._headers(mimetypes.guess_type(target)[0] or "application/octet-stream",
                              len(data), cache)
                self.end_headers()
                self.wfile.write(data)

            def _export(self, events, kind):
                if kind not in {"json", "csv"}:
                    raise ValueError("format must be json or csv")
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
                self._headers(content_type, len(data))
                self.send_header("Content-Disposition",
                                 f"attachment; filename=security-events.{kind}")
                self.end_headers()
                self.wfile.write(data)

        return Handler

    def serve(self):
        server = ThreadingHTTPServer((self.settings.host, self.settings.port), self.handler())
        scheme = "http"
        if self.settings.tls_cert_path and self.settings.tls_key_path:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.settings.tls_cert_path, self.settings.tls_key_path)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        self.logger.info("EDR-AI listening on %s://%s:%s", scheme, self.settings.host,
                         self.settings.port)
        try:
            server.serve_forever(poll_interval=.5)
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            self.scans.shutdown()
            self.store.close()
