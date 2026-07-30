# Detection rules

Runtime detections are deterministic and versioned:

| Rule | ATT&CK | Trigger | False-positive guidance |
| --- | --- | --- | --- |
| EDR-PS-001 | T1059.001 | Encoded PowerShell switch | Approved administration may encode commands |
| EDR-CRED-001 | T1003 | Credential-tool name with LSASS context | Authorized security tests |
| EDR-LOLBIN-001 | T1218 | Signed utility plus remote/script marker | Deployment tooling |
| EDR-PERSIST-001 | T1060 | Run-key modification evidence | Legitimate installers |

Every detection supplies name, reason, version, severity, confidence, ATT&CK
mapping, recommended response, false-positive considerations and a score
breakdown. Risk is severity base plus bounded confidence, intelligence and anomaly
points; it is never random.

The DoS detector uses a sliding window and historical baseline. A finding requires
multiple signals such as rate deviation, SYN dominance, connection failures or
distributed fan-in; one fixed threshold alone is insufficient.

Add rules as reviewed `Rule` objects in `edr_ai/detection.py` and add benign,
positive and false-positive fixtures. Rule tuning must preserve historical event
and alert evidence.
