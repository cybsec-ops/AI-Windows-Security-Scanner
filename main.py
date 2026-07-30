"""EDR-AI-SYSTEM command-line entry point.

Monitoring and scans are restricted to operator-configured local paths. Network
discovery is never started implicitly.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import time
from pathlib import Path

from core.platform.paths import DEFAULT_DATA_DIR, PROJECT_ROOT
from core.platform.scans import ScanManager
from core.platform.storage import EventStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="EDR-AI-SYSTEM defensive security platform")
    subcommands = parser.add_subparsers(dest="command")
    dashboard = subcommands.add_parser("dashboard", help="start the local SOC dashboard")
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=5000)
    scan = subcommands.add_parser("scan", help="scan a path under an authorized root")
    scan.add_argument("scope", nargs="?", default=".")
    scan.add_argument("--root", default=str(PROJECT_ROOT / "dataset"))
    scan.add_argument("--type", choices=("quick", "full", "custom"), default="custom")
    subcommands.add_parser("agent", help="start endpoint monitors")
    return parser


def run_dashboard(host: str, port: int) -> int:
    token = os.getenv("EDR_API_TOKEN")
    if not token:
        print("EDR_API_TOKEN is required; generate a strong random token and store it outside source.", file=sys.stderr)
        return 2
    if host not in {"127.0.0.1", "::1", "localhost"}:
        print("Remote binding requires a production TLS reverse proxy and is disabled by this launcher.", file=sys.stderr)
        return 2
    from gui.dashboard.backend.app import create_app
    app = create_app({"API_TOKEN": token})
    app.run(host=host, port=port, debug=False, use_reloader=False)
    return 0


def run_scan(root: str, scope: str, scan_type: str) -> int:
    from engine.hybrid_pipeline import analyze_file
    store = EventStore(DEFAULT_DATA_DIR / "edr.db")
    try:
        manager = ScanManager(Path(root), store, analyze_file)
        job = manager.start(scope, scan_type)
        while True:
            status = manager.get(job.scan_id)
            print(
                f"\r{status['status']}: {status['processed_objects']}/"
                f"{status['total_objects']} ({status['progress']}%)",
                end="", flush=True,
            )
            if status["status"] in {"completed", "failed", "cancelled"}:
                print()
                if status["error"]:
                    print(status["error"], file=sys.stderr)
                return 0 if status["status"] == "completed" else 1
            time.sleep(0.2)
    finally:
        store.close()


def run_agent() -> int:
    from agent.edr_agent import EDRAgent
    agent = EDRAgent()
    interrupted = False

    def stop_handler(*_: object) -> None:
        nonlocal interrupted
        interrupted = True

    signal.signal(signal.SIGINT, stop_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop_handler)
    agent.start(block=False)
    print("Endpoint monitors started. Press Ctrl+C to stop.")
    while not interrupted:
        time.sleep(0.5)
    agent.stop()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = args.command or "dashboard"
    if command == "dashboard":
        return run_dashboard(getattr(args, "host", "127.0.0.1"), getattr(args, "port", 5000))
    if command == "scan":
        return run_scan(args.root, args.scope, args.type)
    if command == "agent":
        return run_agent()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
