# Architecture

## Data flow

Sensors and authorized scans produce candidate observations. The
`SecurityEvent` model validates required fields and bounded values before an
event can enter the store. Enrichment/detection processors can be attached to
the bounded `EventPipeline`. SQLite provides uniqueness by event ID, indexed
queries, parameterized statements, and write-ahead logging.

The Flask application exposes health, overview, event, scan, DDoS,
threat-intelligence, and quarantine endpoints. Except for the health check, API
routes require an administrator, analyst, or viewer token. Mutating actions
require administrator or analyst privilege; restore is administrator-only.

## Data integrity

- Security events have immutable unique identifiers.
- Duplicate event IDs are ignored.
- Audit entries are JSONL records chained with SHA-256 hashes.
- Quarantine restores verify content hashes.
- Simulation events are explicitly labelled and excluded from default queries.

## Component boundaries

Endpoint-specific collectors remain separate from the web service. The
dashboard can operate without privileged collection. Network scanning and
packet capture are opt-in so that starting the dashboard cannot scan a network.

SQLite is suitable for a single-node deployment. A multi-endpoint production
deployment should use a durable message broker, PostgreSQL or a SIEM datastore,
central identity, and signed sensor-to-server transport.
