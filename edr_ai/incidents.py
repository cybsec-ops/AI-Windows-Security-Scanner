from __future__ import annotations

import json
import uuid

from .audit import AuditLog
from .models import utc_now
from .storage import Store

ALERT_STATES = {"new", "acknowledged", "investigating", "contained", "resolved", "false_positive", "closed"}
INCIDENT_STATES = {"new", "acknowledged", "investigating", "contained", "resolved", "closed"}


class CaseManager:
    def __init__(self, store: Store, audit: AuditLog):
        self.store, self.audit = store, audit

    def create_alert(self, event_id: str, detection_name: str, severity: str,
                     confidence: float, risk_score: float) -> str:
        alert_id, now = f"ALT-{uuid.uuid4().hex[:12].upper()}", utc_now()
        self.store.execute(
            "INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (alert_id, event_id, detection_name, severity, confidence, risk_score,
             "new", "", "[]", now, now),
        )
        return alert_id

    def update_alert(self, alert_id: str, state: str, actor: str, note: str = "") -> None:
        if state not in ALERT_STATES:
            raise ValueError("invalid alert state")
        rows = self.store.query("SELECT notes FROM alerts WHERE alert_id=?", (alert_id,))
        if not rows:
            raise ValueError("alert not found")
        notes = json.loads(rows[0]["notes"])
        if note:
            notes.append({"timestamp": utc_now(), "actor": actor, "text": note[:4000]})
        self.store.execute("UPDATE alerts SET status=?,notes=?,updated_at=? WHERE alert_id=?",
                           (state, json.dumps(notes), utc_now(), alert_id))
        self.audit.record(actor, "alert_status", alert_id, "success", {"state": state})

    def create_incident(self, title: str, alert_ids: list[str], severity: str, actor: str) -> str:
        if not title.strip() or not alert_ids:
            raise ValueError("title and at least one alert are required")
        placeholders = ",".join("?" for _ in alert_ids)
        found = self.store.query(f"SELECT alert_id FROM alerts WHERE alert_id IN ({placeholders})", tuple(alert_ids))
        if len(found) != len(set(alert_ids)):
            raise ValueError("one or more alerts do not exist")
        incident_id, now = f"INC-{uuid.uuid4().hex[:12].upper()}", utc_now()
        self.store.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?)",
                           (incident_id, title[:250], severity, "new", actor,
                            json.dumps(alert_ids), "[]", now, now))
        self.audit.record(actor, "incident_create", incident_id, "success", {"alerts": alert_ids})
        return incident_id
