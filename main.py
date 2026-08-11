from __future__ import annotations

import argparse
import getpass

from edr_ai.api import Application
from edr_ai.config import Settings
from edr_ai.logging_utils import configure_logging


def main() -> int:
    parser = argparse.ArgumentParser(description="EDR-AI defensive SOC platform")
    parser.add_argument("--check", action="store_true", help="validate startup and exit")
    parser.add_argument("--migration-status", action="store_true", help="show database migration status")
    parser.add_argument("--bootstrap-admin", metavar="USERNAME",
                        help="create the first administrator; prompts securely for a password")
    args = parser.parse_args()
    settings = Settings.load()
    settings.ensure_directories()
    logger = configure_logging(settings.log_dir)
    application = Application(settings, logger)
    if args.migration_status:
        print(__import__("json").dumps(application.store.migration_status(), indent=2))
        application.store.close()
        return 0
    if args.bootstrap_admin:
        first = getpass.getpass("New administrator password: ")
        second = getpass.getpass("Confirm password: ")
        if first != second:
            application.store.close()
            raise ValueError("password confirmation does not match")
        user_id = application.auth.bootstrap_admin(args.bootstrap_admin, first)
        print(f"Administrator created: {user_id}")
        application.store.close()
        return 0
    if args.check:
        print("EDR-AI startup check passed")
        application.store.close()
        return 0
    application.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
