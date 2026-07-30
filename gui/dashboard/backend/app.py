from __future__ import annotations

import hmac
import os
from functools import wraps
from pathlib import Path

from flask import Flask, abort, g, jsonify, request, send_from_directory

from core.platform.audit import AuditLog
from core.platform.paths import DEFAULT_DATA_DIR, DEFAULT_LOG_DIR, PROJECT_ROOT
from core.platform.scans import ScanManager
from core.platform.storage import EventStore
from engine.ddos_detector import DefensiveTrafficAnalyzer
from engine.threat_intelligence import Indicator, IndicatorCache
from quarantine.quarantine_manager import QuarantineManager


FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"


def _default_analyzer(path: str) -> dict:
    from engine.hybrid_pipeline import analyze_file
    return analyze_file(path)


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
    app.config.from_mapping(
        API_TOKEN=os.getenv("EDR_API_TOKEN", ""),
        ADMIN_TOKEN=os.getenv("EDR_ADMIN_TOKEN", ""),
        ANALYST_TOKEN=os.getenv("EDR_ANALYST_TOKEN", ""),
        VIEWER_TOKEN=os.getenv("EDR_VIEWER_TOKEN", ""),
        DATA_DIR=str(DEFAULT_DATA_DIR),
        AUTHORIZED_SCAN_ROOT=str(PROJECT_ROOT / "dataset"),
        TESTING=False,
    )
    if config:
        app.config.update(config)

    data_dir = Path(app.config["DATA_DIR"])
    store = EventStore(data_dir / "edr.db")
    audit = AuditLog(Path(app.config.get("AUDIT_LOG", DEFAULT_LOG_DIR / "audit.jsonl")))
    analyzer = app.config.get("FILE_ANALYZER", _default_analyzer)
    scans = ScanManager(Path(app.config["AUTHORIZED_SCAN_ROOT"]), store, analyzer)
    traffic = DefensiveTrafficAnalyzer()
    intelligence = IndicatorCache()
    quarantine = QuarantineManager(
        Path(app.config.get("QUARANTINE_DIR", PROJECT_ROOT / "quarantine_storage")),
        Path(app.config.get("RESTORE_ROOT", PROJECT_ROOT)),
    )
    app.extensions.update(
        event_store=store, audit_log=audit, scan_manager=scans,
        traffic_analyzer=traffic, indicator_cache=intelligence, quarantine_manager=quarantine,
    )

    def require_roles(*allowed_roles):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                configured = {
                    "administrator": app.config["ADMIN_TOKEN"] or app.config["API_TOKEN"],
                    "analyst": app.config["ANALYST_TOKEN"],
                    "viewer": app.config["VIEWER_TOKEN"],
                }
                configured = {role: token for role, token in configured.items() if token}
                if not configured:
                    abort(401)
                provided = request.headers.get("X-EDR-Token", "")
                role = next(
                    (role for role, token in configured.items() if hmac.compare_digest(provided, token)),
                    None,
                )
                if role is None:
                    abort(401)
                if role not in allowed_roles:
                    abort(403)
                g.edr_role = role
                return view(*args, **kwargs)
            return wrapped
        return decorator

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; connect-src 'self'"
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def home():
        return send_from_directory(FRONTEND_DIR, "index.html")

    @app.get("/api/health")
    def health():
        return jsonify({
            "status": "healthy",
            "components": {
                "database": "healthy",
                "scan_engine": "available",
                "ddos_analyzer": "available",
                "threat_intelligence": "available",
            },
        })

    @app.get("/api/overview")
    @require_roles("administrator", "analyst", "viewer")
    def overview():
        result = store.overview()
        result.update({
            "scans": scans.list()[:10],
            "ddos": traffic.analyze(),
            "data_source": "observed_telemetry",
        })
        return jsonify(result)

    @app.get("/api/events")
    @require_roles("administrator", "analyst", "viewer")
    def events():
        return jsonify(store.list_events(
            severity=request.args.get("severity"),
            category=request.args.get("category"),
            endpoint_id=request.args.get("endpoint_id"),
            limit=request.args.get("limit", 100),
            offset=request.args.get("offset", 0),
            include_simulation=request.args.get("include_simulation") == "true",
        ))

    @app.post("/api/scans")
    @require_roles("administrator", "analyst")
    def start_scan():
        payload = request.get_json(silent=True) or {}
        try:
            job = scans.start(payload.get("scope", "."), payload.get("scan_type", "quick"))
        except ValueError as error:
            return jsonify({"error": str(error)}), 400
        audit.append("api-user", "scan.start", "accepted", {"scan_id": job.scan_id, "scope": job.scope})
        return jsonify(job.public()), 202

    @app.get("/api/scans")
    @require_roles("administrator", "analyst", "viewer")
    def list_scans():
        return jsonify(scans.list())

    @app.post("/api/scans/<scan_id>/<action>")
    @require_roles("administrator", "analyst")
    def control_scan(scan_id: str, action: str):
        try:
            result = scans.control(scan_id, action)
        except KeyError:
            return jsonify({"error": "scan not found"}), 404
        except ValueError as error:
            return jsonify({"error": str(error)}), 409
        audit.append("api-user", f"scan.{action}", "accepted", {"scan_id": scan_id})
        return jsonify(result)

    @app.get("/api/ddos")
    @require_roles("administrator", "analyst", "viewer")
    def ddos_status():
        return jsonify(traffic.analyze())

    @app.post("/api/threat-intelligence/indicators")
    @require_roles("administrator", "analyst")
    def add_indicator():
        payload = request.get_json(silent=True) or {}
        try:
            indicator = Indicator(
                indicator_type=payload["indicator_type"],
                value=payload["value"],
                provider=payload.get("provider", "manual"),
                confidence=int(payload.get("confidence", 0)),
                threat_category=payload.get("threat_category", "unknown"),
                tlp=payload.get("tlp", "TLP:CLEAR"),
                tags=tuple(payload.get("tags", [])),
            )
        except (KeyError, TypeError, ValueError) as error:
            return jsonify({"error": str(error)}), 400
        changed = intelligence.add(indicator)
        audit.append("api-user", "indicator.add", "created" if changed else "unchanged", {
            "indicator_type": indicator.indicator_type,
            "provider": indicator.provider,
            "indicator_key": indicator.key,
        })
        return jsonify({"created": changed, "indicator": indicator.to_dict()}), 201 if changed else 200

    @app.get("/api/quarantine")
    @require_roles("administrator", "analyst", "viewer")
    def list_quarantine():
        return jsonify(quarantine.list_items())

    @app.post("/api/quarantine/<item_id>/restore")
    @require_roles("administrator")
    def restore_quarantine(item_id: str):
        payload = request.get_json(silent=True) or {}
        if payload.get("confirm") is not True:
            return jsonify({
                "error": "explicit confirmation is required",
                "expected_effect": "move the verified file out of protected quarantine storage",
                "rollback": "the restored file can be quarantined again",
            }), 409
        try:
            result = quarantine.restore(item_id, payload.get("destination"))
        except KeyError:
            return jsonify({"error": "quarantine item not found"}), 404
        except (ValueError, FileExistsError) as error:
            return jsonify({"error": str(error)}), 409
        audit.append(g.edr_role, "quarantine.restore", "completed", {
            "item_id": item_id, "restored_path": result["restored_path"],
        })
        return jsonify(result)

    @app.errorhandler(401)
    def unauthorized(_):
        return jsonify({"error": "valid X-EDR-Token required"}), 401

    @app.errorhandler(403)
    def forbidden(_):
        return jsonify({"error": "role is not authorized for this operation"}), 403

    return app


app = create_app()


if __name__ == "__main__":
    if not app.config["API_TOKEN"]:
        raise SystemExit("Set EDR_API_TOKEN before starting the dashboard")
    app.run(host="127.0.0.1", port=int(os.getenv("EDR_PORT", "5000")), debug=False)
