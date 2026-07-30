from __future__ import annotations

import json
import logging
import re
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path
from typing import Any

from .models import sanitize_text, utc_now

_SECRET = re.compile(
    r"(?i)(authorization|api[_-]?key|token|password|secret)([\"'\s:=]+)([^,;\s\"']+)"
)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if re.search(r"(?i)token|secret|password|api.?key|authorization", k)
                    else redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        clean = sanitize_text(value).replace("\r", "\\r").replace("\n", "\\n")
        return _SECRET.sub(r"\1\2[REDACTED]", clean)
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": utc_now(),
            "level": record.levelname,
            "module": record.name,
            "operation": getattr(record, "operation", ""),
            "result": getattr(record, "result", ""),
            "correlation_id": getattr(record, "correlation_id", ""),
            "message": redact(record.getMessage()),
        }
        if record.exc_info:
            payload["error_type"] = record.exc_info[0].__name__
        return json.dumps(redact(payload), separators=(",", ":"), ensure_ascii=True)


def configure_logging(log_dir: Path) -> logging.Logger:
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("edr_ai")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    structured = TimedRotatingFileHandler(
        log_dir / "application.jsonl", when="midnight", backupCount=30, encoding="utf-8"
    )
    structured.suffix = "%Y-%m-%d"
    structured.setFormatter(JsonFormatter())
    logger.addHandler(console)
    logger.addHandler(structured)
    logger.propagate = False
    return logger
