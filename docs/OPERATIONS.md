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

Use an orchestrator secret, TLS reverse proxy and non-placeholder token in
production. Do not bake secrets into the image.

## Troubleshooting

- `Sysmon telemetry is unavailable`: install/configure Sysmon and grant Event Log
  Reader access.
- `EDR_API_TOKEN is required`: a non-loopback listener must be authenticated.
- Empty dashboard: no events have been submitted; this is expected and is not
  replaced with fabricated data.
- Database unavailable: stop the service, verify data-directory permissions and
  free space, restore a consistent backup if necessary.
