# Operations

## Configuration

Non-secret defaults live in `config/config.yaml`. Secrets are environment
variables. Never put tokens in YAML, source code, frontend assets, screenshots,
or logs.

The default database is `data/edr.db`; the audit chain is
`logs/audit.jsonl`; protected files are under `quarantine_storage`.

## Startup and shutdown

Start the dashboard with `python main.py dashboard`. Stop it with Ctrl+C or the
service manager supervising the process. Start endpoint monitors separately
with `python main.py agent`. The agent propagates shutdown to its workers.

The Windows service wrapper expects a packaged executable under `dist`; do not
install that service until a signed executable has been built and its path
verified.

## Backup and recovery

Stop writers or use SQLite's online backup facility before copying `edr.db`.
Back up the database, audit log, and quarantine storage together. Protect backup
access and encryption keys separately. Test restore procedures on an isolated
host. Never restore quarantine content without analyst approval and hash
verification.

## Troubleshooting

- `EDR_API_TOKEN is required`: set a strong environment token before launch.
- Dashboard shows disconnected: enter the same token and verify `/api/health`.
- Empty charts: this is expected when no genuine events exist.
- Scan rejected: the scope is missing or outside the authorized scan root.
- Model import failure: verify `engine/ml_model/model.pkl` and matching
  scikit-learn/feature schema; the scanner reports a failed job.
- Registry access denied: run only the endpoint agent with the least privileges
  needed; inaccessible keys are skipped.
- Packet capture unavailable: it is disabled by default and may require Npcap
  and elevated permissions on an authorized endpoint.

## Retention

SQLite events and JSONL audit records currently require an external retention
job. Define retention by legal/security policy, archive before deletion, and
preserve incident evidence. Do not truncate the active audit chain without
recording a signed checkpoint.
