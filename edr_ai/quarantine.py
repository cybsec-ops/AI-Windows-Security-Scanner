from __future__ import annotations

import hashlib
import os
import shutil
import stat
import uuid
from pathlib import Path

from .audit import AuditLog
from .models import utc_now
from .storage import Store


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class QuarantineManager:
    def __init__(self, root: Path, store: Store, audit: AuditLog):
        self.root, self.store, self.audit = root.resolve(), store, audit
        self.root.mkdir(parents=True, exist_ok=True)

    def quarantine(self, source: Path, reason: str, actor: str, confirmed: bool = False) -> dict:
        source = source.resolve(strict=True)
        if not source.is_file() or source.is_symlink():
            raise ValueError("only regular, non-symlink files can be quarantined")
        if self.root in source.parents:
            raise ValueError("file is already inside quarantine")
        if not confirmed:
            return {"status": "confirmation_required", "target": str(source), "reason": reason,
                    "expected_effect": "The file will be moved out of its original location.",
                    "rollback": "Restore through the quarantine workflow."}
        item_id, digest, size = str(uuid.uuid4()), sha256_file(source), source.stat().st_size
        destination = self.root / f"{item_id}.quarantine"
        shutil.move(str(source), destination)
        try:
            destination.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        self.store.execute(
            "INSERT INTO quarantine VALUES(?,?,?,?,?,?,?,?,?)",
            (item_id, str(source), str(destination), digest, size, reason[:1000], utc_now(), None, "quarantined"),
        )
        self.audit.record(actor, "quarantine", str(source), "success",
                          {"item_id": item_id, "sha256": digest, "reason": reason})
        return {"status": "quarantined", "item_id": item_id, "sha256": digest, "size": size}

    def restore(self, item_id: str, actor: str, confirmed: bool = False,
                destination: Path | None = None) -> dict:
        rows = self.store.query("SELECT * FROM quarantine WHERE item_id=?", (item_id,))
        if not rows or rows[0]["status"] != "quarantined":
            raise ValueError("active quarantine item not found")
        row = rows[0]
        target = (destination or Path(row["original_path"])).resolve()
        if not confirmed:
            return {"status": "confirmation_required", "target": str(target),
                    "reason": "Restore a quarantined file", "expected_effect": "File becomes accessible.",
                    "rollback": "Quarantine the file again."}
        stored = Path(row["stored_path"]).resolve()
        if self.root not in stored.parents or not stored.is_file():
            raise ValueError("quarantine storage integrity error")
        if sha256_file(stored) != row["sha256"]:
            raise ValueError("quarantined file hash mismatch")
        if target.exists():
            raise FileExistsError("restore destination already exists")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(stored), target)
        self.store.execute("UPDATE quarantine SET status='restored', restored_at=? WHERE item_id=?",
                           (utc_now(), item_id))
        self.audit.record(actor, "restore", str(target), "success", {"item_id": item_id})
        return {"status": "restored", "path": str(target), "sha256": row["sha256"]}
