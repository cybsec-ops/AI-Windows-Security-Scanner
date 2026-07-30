"""Conservative PE metadata analyzer.

This module does not load the legacy pickle model and does not claim that a file is
malware. It produces explainable static-analysis signals for analyst review.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

import numpy as np
import pefile


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    frequencies = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probabilities = frequencies[frequencies > 0] / len(data)
    return float(-np.sum(probabilities * np.log2(probabilities)))


def extract_features(path: Path) -> dict:
    path = path.resolve(strict=True)
    if not path.is_file() or path.is_symlink():
        raise ValueError("target must be a regular, non-symlink file")
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=True)
    return {
        "size": len(data),
        "entropy": round(entropy(data), 3),
        "sections": len(pe.sections),
        "imports": len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])),
        "exports": len(getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])),
        "has_debug_directory": bool(getattr(pe, "DIRECTORY_ENTRY_DEBUG", None)),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def assess(features: dict) -> dict:
    signals = []
    if features["entropy"] >= 7.2:
        signals.append({"name": "high_entropy", "weight": 25, "reason": "Entropy can indicate packing or encryption."})
    if features["sections"] == 0 or features["sections"] > 12:
        signals.append({"name": "unusual_section_count", "weight": 15, "reason": "PE section count is atypical."})
    if features["size"] < 4096:
        signals.append({"name": "very_small_pe", "weight": 10, "reason": "The executable is unusually small."})
    score = min(100, sum(signal["weight"] for signal in signals))
    classification = "suspicious" if score >= 40 else "informational" if signals else "unknown"
    return {
        "classification": classification, "risk_score": score, "confidence": 0.55 if signals else 0.2,
        "signals": signals,
        "limitations": "Static metadata is not a malware verdict. Validate with signatures, reputation, and behavior.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Explainable PE metadata analysis")
    parser.add_argument("target", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = {"file": str(args.target.resolve()), "features": extract_features(args.target)}
        result["assessment"] = assess(result["features"])
    except (OSError, ValueError, pefile.PEFormatError) as exc:
        parser.error(str(exc))
    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.resolve().write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
