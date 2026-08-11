from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    base_dir: Path
    data_dir: Path
    log_dir: Path
    quarantine_dir: Path
    host: str
    port: int
    simulation_mode: bool
    api_token: str | None
    retention_days: int
    cors_origins: tuple[str, ...] = ()
    secure_cookies: bool = False
    session_seconds: int = 3600
    max_request_bytes: int = 1024 * 1024
    tls_cert_path: Path | None = None
    tls_key_path: Path | None = None

    @classmethod
    def load(cls, base_dir: Path | None = None) -> "Settings":
        root = (base_dir or Path(__file__).resolve().parents[1]).resolve()
        data = Path(os.getenv("EDR_DATA_DIR", str(root / "data"))).resolve()
        host = os.getenv("EDR_HOST", "127.0.0.1")
        if host not in {"127.0.0.1", "localhost", "::1"} and not os.getenv("EDR_API_TOKEN"):
            raise ValueError("EDR_API_TOKEN is required when binding beyond loopback")
        try:
            port = int(os.getenv("EDR_PORT", "8765"))
            retention = int(os.getenv("EDR_LOG_RETENTION_DAYS", "30"))
            session_seconds = int(os.getenv("EDR_SESSION_SECONDS", "3600"))
            max_request_bytes = int(os.getenv("EDR_MAX_REQUEST_BYTES", str(1024 * 1024)))
        except ValueError as exc:
            raise ValueError("EDR_PORT and EDR_LOG_RETENTION_DAYS must be integers") from exc
        if (not 1 <= port <= 65535 or not 1 <= retention <= 3650
                or not 300 <= session_seconds <= 86400
                or not 1024 <= max_request_bytes <= 16 * 1024 * 1024):
            raise ValueError("Port or retention setting is outside the allowed range")
        cert = os.getenv("EDR_TLS_CERT_PATH")
        key = os.getenv("EDR_TLS_KEY_PATH")
        if bool(cert) != bool(key):
            raise ValueError("EDR_TLS_CERT_PATH and EDR_TLS_KEY_PATH must be configured together")
        return cls(
            base_dir=root,
            data_dir=data,
            log_dir=data / "logs",
            quarantine_dir=data / "quarantine",
            host=host,
            port=port,
            simulation_mode=_bool_env("EDR_SIMULATION_MODE"),
            api_token=os.getenv("EDR_API_TOKEN"),
            retention_days=retention,
            cors_origins=tuple(
                item.strip() for item in os.getenv("EDR_CORS_ORIGINS", "").split(",") if item.strip()
            ),
            secure_cookies=_bool_env("EDR_SECURE_COOKIES"),
            session_seconds=session_seconds,
            max_request_bytes=max_request_bytes,
            tls_cert_path=Path(cert).resolve() if cert else None,
            tls_key_path=Path(key).resolve() if key else None,
        )

    def ensure_directories(self) -> None:
        for path in (self.data_dir, self.log_dir, self.quarantine_dir):
            path.mkdir(parents=True, exist_ok=True)
