from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_LOG_DIR = PROJECT_ROOT / "logs"
DEFAULT_QUARANTINE_DIR = PROJECT_ROOT / "quarantine_storage"
SIGMA_DIR = PROJECT_ROOT / "signature" / "sigma"


def confined_path(root: Path, candidate: str | Path) -> Path:
    """Resolve a path and reject traversal outside *root*."""
    resolved_root = root.resolve()
    raw = Path(candidate)
    resolved = (resolved_root / raw).resolve() if not raw.is_absolute() else raw.resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise ValueError("path is outside the authorized root")
    return resolved
