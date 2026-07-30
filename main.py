from __future__ import annotations

import argparse

from edr_ai.api import Application
from edr_ai.config import Settings
from edr_ai.logging_utils import configure_logging


def main() -> int:
    parser = argparse.ArgumentParser(description="EDR-AI defensive SOC platform")
    parser.add_argument("--check", action="store_true", help="validate startup and exit")
    args = parser.parse_args()
    settings = Settings.load()
    settings.ensure_directories()
    logger = configure_logging(settings.log_dir)
    application = Application(settings, logger)
    if args.check:
        print("EDR-AI startup check passed")
        application.store.close()
        return 0
    application.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
