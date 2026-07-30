# Contributing

Use Python 3.11+, type hints, bounded inputs and parameterized database operations.
PowerShell must use repository-relative paths, approved telemetry scopes and
`$ErrorActionPreference = "Stop"`. Never add malware, credentials, private
telemetry, `.env` files or attack-generation features.

Before proposing a change:

```powershell
python -m unittest discover -s tests -v
python -m compileall -q edr_ai tests main.py
python main.py --check
```

Detection changes require a stable rule ID/version, evidence, ATT&CK mapping,
explainable severity/confidence/risk, remediation advice, false-positive guidance,
positive fixtures and benign fixtures. DoS tests must analyze synthetic metadata
only and must never transmit a flood.

Document new settings and provider permissions. Keep simulation data isolated and
visibly labelled. Do not silently delete alerts or historical evidence when
tuning rules.
