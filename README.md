# EDR-AI-SYSTEM

EDR-AI-SYSTEM is a Windows-oriented defensive endpoint monitoring project with a
local SOC dashboard. This modernization preserves the original YARA/ML scanning
and endpoint sensors while adding validated security events, durable event
storage, background scan jobs, evidence-driven visualizations, explainable risk
scoring, defensive traffic analytics, IOC normalization, audit records, and safe
quarantine restoration.

The software is intended only for endpoints and networks owned by, or explicitly
authorized for, the operator. Network discovery and packet capture are disabled
by default.

## Architecture

```text
Endpoint sensors / authorized scans
                |
                v
Validated SecurityEvent model
                |
                v
Bounded event processing and enrichment
                |
                v
SQLite event store + hash-chained audit log
                |
                v
Authenticated SOC API
                |
                v
Responsive SOC dashboard and analyst actions
```

Important modules:

- `core/platform/events.py`: normalized, validated event schema.
- `core/platform/storage.py`: parameterized SQLite persistence and deduplication.
- `core/platform/risk.py`: deterministic, explainable risk scoring.
- `core/platform/scans.py`: confined background scan jobs and progress.
- `engine/ddos_detector.py`: passive sliding-window DoS/DDoS analysis.
- `engine/threat_intelligence.py`: provider-independent IOC validation/cache.
- `quarantine/quarantine_manager.py`: verified quarantine and restore workflow.
- `gui/dashboard/backend/app.py`: authenticated local API.
- `gui/dashboard/frontend/`: accessible SOC console driven by stored telemetry.

See [architecture.md](docs/architecture.md) and [operations.md](docs/operations.md).

## Installation

Requirements:

- Python 3.11+
- Windows for endpoint registry/service sensors
- Npcap/Nmap only when their corresponding authorized integrations are enabled

PowerShell:

```powershell
Set-Location C:\EDR-Ai-System
.\installer.ps1
```

Manual:

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

Do not commit `.env`. Secrets belong in environment variables or an operating
system credential store.

## Launching the dashboard

Generate and retain a strong token outside the repository:

```powershell
$env:EDR_API_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
.\venv\Scripts\python.exe main.py dashboard
```

Open `http://127.0.0.1:5000`, enter the token in the console, and select
**Connect**. The launcher deliberately rejects non-loopback binds. Put a
production WSGI server behind an authenticated TLS reverse proxy for remote use.

Separate role tokens can be configured:

```text
EDR_ADMIN_TOKEN
EDR_ANALYST_TOKEN
EDR_VIEWER_TOKEN
```

`EDR_API_TOKEN` remains an administrator-compatible fallback.

## Running scans and sensors

The default authorized scan root is `dataset`. A requested scope must remain
inside the configured root.

```powershell
.\venv\Scripts\python.exe main.py scan . --root .\dataset --type quick
.\venv\Scripts\python.exe main.py agent
```

The dashboard Scan Centre starts the same real background scanner. Progress is
derived from processed objects; it is not timer-generated.

## Event and detection contract

Events include a UUID, UTC timestamp, category/source, endpoint/process/network
and file context where available, detection/rule identity, severity, confidence,
risk, MITRE mapping, evidence, threat-intelligence matches, response result, and
correlation/incident identifiers.

Risk is calculated from named inputs: severity, confidence, verified signature
matches, active threat-intelligence matches, and correlation count. The evidence
records the explanation. No random risk values are used.

Radar blips and MITRE cells are rendered only from stored events. Simulation
events have an explicit `simulation` flag and are excluded by default.

## Defensive DoS/DDoS analysis

The analyzer accepts passive traffic metadata, maintains a sliding window and
rolling baseline, and evaluates:

- rate deviation from baseline;
- incomplete TCP handshakes;
- repeated connection failures;
- distributed fan-in;
- UDP dominance;
- source entropy, top sources, ports, and bandwidth.

It never generates traffic and does not automatically block sources. Automated
tests use RFC documentation address ranges and in-memory fixtures.

## Threat intelligence

The current provider-independent layer validates and normalizes IPs, domains,
HTTP(S) URLs, email addresses, CVEs, and MD5/SHA-1/SHA-256 hashes. It deduplicates
indicators by normalized value and retains the higher-confidence record.

Provider polling, STIX/TAXII, MISP/OpenCTI adapters, durable feed storage, TTL
expiration, and rate-limit scheduling remain production integration work.

## Quarantine and restoration

Quarantine uses opaque IDs rather than attacker-controlled filenames. Metadata
contains original/stored paths, hash, size, UTC timestamp, reason, and detection
source. Restore verifies SHA-256, rejects traversal, refuses to overwrite files,
and requires explicit administrator confirmation through the API.

## Tests

```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

The suite covers event validation, storage/deduplication, risk explanations,
redaction, path confinement, background scans, defensive DDoS fixtures, IOC
normalization, API authentication/roles, and quarantine/restore integrity.

## Current limitations

- The workspace supplied for this modernization contains no `.git` metadata, so
  the `codex/soc-siem-upgrade` branch cannot be independently verified.
- Incident/case persistence, analyst notes, suppression/rule tuning, report
  generation, PCAP investigation, and firewall rollback adapters are not yet
  implemented.
- IOC cache and traffic baseline are currently in memory.
- The passive traffic analyzer is tested but is not connected to a privileged
  packet collector by default.
- The legacy ML model and its training provenance need independent validation
  before production trust decisions.
- API tokens provide coarse local RBAC. Production deployments need identity
  federation, token rotation, rate limiting, CSRF-aware browser sessions, and TLS.
- Docker supports the dashboard/core services; Windows registry and ETW sensors
  must run on a Windows endpoint.

## Security reporting and troubleshooting

See [security.md](docs/security.md) for the trust model and
[operations.md](docs/operations.md) for startup, backup, recovery, and common
failure modes.
