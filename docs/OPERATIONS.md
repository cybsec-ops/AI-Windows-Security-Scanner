# Installation and operations

## Install

Core operation uses Python 3.11's standard library:

```powershell
.\installer.ps1
```

For PE metadata analysis and offline model-development utilities:

```powershell
.\installer.ps1 -InstallOptionalAnalysisDependencies
```

Install Sysmon only after reviewing `sysmon/sysmon_config.xml` against your privacy
and telemetry policy. Use the Microsoft-supplied binary and verify its signature.

## Identity bootstrap

Install the pinned runtime dependencies before enabling local accounts. Create the
first administrator interactively; no default password is created or accepted:

```powershell
python -m pip install -r requirements.txt
python main.py --bootstrap-admin <username>
```

The password is read without terminal echo and hashed with Argon2id. Until the
first user exists, loopback-only bootstrap mode preserves local assessment access.
Bootstrap mode closes automatically after the first account is created. The legacy
environment bearer token is retained only as an explicit recovery compatibility
bridge and should be replaced with scoped service tokens.

Inspect migrations without changing application evidence:

```powershell
python main.py --migration-status
```

## Configuration

Settings are process environment variables; no `.env` file is read:

| Variable | Default | Purpose |
| --- | --- | --- |
| `EDR_HOST` | `127.0.0.1` | Listener address |
| `EDR_PORT` | `8765` | Listener port |
| `EDR_DATA_DIR` | repository `data` | Runtime state |
| `EDR_API_TOKEN` | unset | Bearer token; mandatory beyond loopback |
| `EDR_SIMULATION_MODE` | false | Enables isolated simulation endpoint |
| `EDR_LOG_RETENTION_DAYS` | 30 | Validated retention setting |
| `EDR_SESSION_SECONDS` | 3600 | Session lifetime, 300–86400 seconds |
| `EDR_MAX_REQUEST_BYTES` | 1048576 | JSON request limit, maximum 16 MiB |
| `EDR_CORS_ORIGINS` | unset | Comma-separated exact browser origins |
| `EDR_SECURE_COOKIES` | false | Add `Secure` to session cookies; required behind HTTPS |
| `EDR_TLS_CERT_PATH`, `EDR_TLS_KEY_PATH` | unset | Optional protected HTTPS certificate/key paths |

Start and stop:

```powershell
python main.py
# Stop cleanly with Ctrl+C
```

Run `scripts/collect_sysmon.ps1` for a bounded genuine telemetry collection.
Scan Centre scans only a user-selected directory inside this authorized repository.
It reports progress and throughput and supports pause/resume/cancel without
blocking the dashboard.

## Dashboard workflow

SOC Overview shows calculated stored-event counts, endpoint count, open alerts,
incidents, risk, event table, severity distribution and event-driven radar. Alerts
and incidents retain status and notes. MITRE coverage is generated only when a
detection event includes a technique. Log Explorer filters events and exports
bounded JSON/CSV results.

DoS/DDoS Defence reports sliding-window traffic rate, baseline deviation, SYN and
failure ratios, distributed fan-in, source entropy and top targets. Tests use
metadata fixtures; never test by flooding a service.

## Docker

The container exposes the API but does not collect Windows Sysmon logs:

```powershell
docker build -t edr-ai .
docker run --rm -p 8765:8765 -e EDR_HOST=0.0.0.0 -e EDR_API_TOKEN="<provide-at-runtime>" -v edr-data:/data edr-ai
```

The image uses a non-root UID, a multi-stage dependency build, a persistent `/data`
volume, and a health check. Use a read-only root filesystem, a writable `/data`
volume, CPU/memory/PID limits, an orchestrator secret, and TLS termination. The
example `deploy/nginx.conf.example` is a starting point, not a complete production
deployment. Do not bake secrets into the image.

## Sysmon validation

`scripts/validate_sysmon.ps1` calculates SHA-256 and verifies that each bundled
executable has a valid Authenticode signature from Microsoft Corporation. It does
not execute or install Sysmon. A failed check returns a non-zero exit code and must
block execution. Collection reads event IDs 1, 3, 7, 8, 11, 12, 13, and 22, bounded
by `-MaxEvents` (maximum 1000). Process and command-line metadata can contain
personal or credential-adjacent information; review the XML exclusions, access
policy, retention, and local law before collection. Installation, configuration,
start, and removal require an explicitly authorized administrator.

## Troubleshooting

- `Sysmon telemetry is unavailable`: install/configure Sysmon and grant Event Log
  Reader access.
- `EDR_API_TOKEN is required`: a non-loopback listener must be authenticated.
- Empty dashboard: no events have been submitted; this is expected and is not
  replaced with fabricated data.
- Database unavailable: stop the service, verify data-directory permissions and
  free space, restore a consistent backup if necessary.
