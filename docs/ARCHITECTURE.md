# Architecture and event schema

## Pipeline

```text
Authorized sensors (Sysmon / scanner / integrations)
  -> validation and normalization
  -> threat-intelligence matching
  -> deterministic rules and sliding-window traffic analysis
  -> explainable risk scoring
  -> alerts and incidents
  -> analyst review and confirmed response
  -> structured and tamper-evident audit records
```

`main.py` loads secure settings and starts a threaded loopback HTTP service.
`edr_ai.api.Application` composes SQLite storage, the pipeline, case management,
audit, quarantine and background scan services. SQLite uses WAL mode,
parameterized queries and bounded API result sets. Event fingerprints prevent
duplicate ingestion.

The browser dashboard polls bounded API views every ten seconds. Empty views are
explicit. Radar blips and ATT&CK cells are created only from stored event evidence;
simulation records remain labelled.

## Normalized event

`SecurityEvent` validates UUID-like event identity, timezone-aware UTC timestamp,
category, source, endpoint, process/PID/parent, path and command line, network
addresses/ports/protocol/direction, file metadata and hashes, rule/version,
severity/confidence/risk, ATT&CK tactic/technique, threat-intelligence matches,
evidence/raw reference, response result, correlation/incident ID, and simulation
provenance. Unknown input fields are discarded and malformed addresses, ports,
scores, categories and timestamps are rejected.

## Data and lifecycle

Runtime data is under `data/` by default:

- `edr.db`: events, indicators, alerts, incidents, quarantine metadata and audit.
- `logs/application.jsonl`: structured application logs, rotated daily.
- `quarantine/`: access-restricted quarantine payloads with random IDs.

Set `EDR_DATA_DIR` to move runtime state. Back up the SQLite database and quarantine
directory together while the service is stopped. Restore both to the same paths,
then run `python main.py --check`.

## Integrations

The provider-independent indicator store supports IP, domain, URL, SHA-256, SHA-1,
MD5, email and CVE records with provider, confidence, category, timestamps, expiry,
TLP and tags. Network provider adapters (TAXII, MISP, OpenCTI, vendor APIs) are
extension points and are not enabled without configuration.
