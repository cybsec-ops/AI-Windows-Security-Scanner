# EDR-AI Security Operations Platform

EDR-AI is a defensive, local-first endpoint and network security platform. Version
2 replaces the original collection of hard-coded scripts with a normalized event
pipeline, explainable detections, SQLite persistence, structured logging, incident
workflows, threat-intelligence matching, safe DoS/DDoS analytics, reversible
quarantine, a background scanner, and a responsive SOC dashboard.

The legacy Sysmon configuration and supporting scripts remain available. The new
PowerShell collector submits genuine Windows Event Log records to the platform.
No demo events are generated in production mode.

## Quick start

Requirements: Windows 10/11 or Server, Python 3.11+, and PowerShell 5.1+.
Sysmon is optional but required for Sysmon telemetry.

```powershell
Set-Location C:\EDR-Ai-System-Git
python main.py --check
python main.py
```

Open <http://127.0.0.1:8765>. In another administrator or Event Log Reader shell,
submit genuine Sysmon records:

```powershell
.\scripts\collect_sysmon.ps1 -MaxEvents 200
```

The default listener is loopback-only. To bind to another interface, set
`EDR_HOST` and a strong `EDR_API_TOKEN` in the process environment. Never put
tokens in source files or frontend code.

## Safe operating modes

- Production/default: accepts only submitted telemetry; simulation endpoints are
  disabled.
- Simulation/Demo: set `EDR_SIMULATION_MODE=true` before startup. Simulation
  events must use `/api/simulation/events`; the backend forces their source to
  `simulation`, stores a simulation flag, and displays separate counts and labels.
- Response: disruptive actions require an explicit `confirmed` flag. No automatic
  process termination, firewall modification, or endpoint isolation is enabled.

This software must only monitor systems and networks owned by or explicitly
authorized by the operator. The DoS module analyzes metadata and contains no
flooding or attack-generation capability.

## Documentation

- [Architecture and event schema](docs/ARCHITECTURE.md)
- [Installation and operations](docs/OPERATIONS.md)
- [Security model and response](docs/SECURITY.md)
- [Detection rules](docs/DETECTIONS.md)
- [Development and testing](CONTRIBUTING.md)

## Testing

```powershell
python -m unittest discover -s tests -v
python -m compileall -q edr_ai tests main.py
python main.py --check
```

Tests use harmless local files and RFC 5737/3849 documentation addresses. They do
not generate network traffic, use malware, or contact external threat services.

## Optional PE metadata analysis

Install `requirements.txt`, then run:

```powershell
python .\ml\ml_detector.py C:\Path\To\Authorized\File.exe
```

The result is an explainable static metadata assessment, not a malware verdict.
The legacy pickle model is deliberately not loaded by the runtime.
