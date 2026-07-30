# Security model

## Roles

- Administrator: configuration, scans, IOC changes, and confirmed restore.
- SOC analyst: telemetry access, scans, and IOC changes.
- Viewer: read-only telemetry access.

Tokens are compared in constant time and are never returned by the API. The web
server adds content-type, framing, referrer, cache, and content-security headers.

## Safe defaults

- Loopback dashboard binding only.
- Debug mode disabled.
- Network scanning and packet capture disabled.
- Automatic process termination, quarantine, and blocking disabled.
- Explicit confirmation for restore.
- Authorized-root confinement for scans and restores.
- Bounded scan/event queues.
- Provider requests have timeouts and sanitized failures.

## Production hardening

Before internet or enterprise exposure:

1. Use a production WSGI server and TLS reverse proxy.
2. Replace static tokens with OIDC/SAML identity, MFA, rotation, and sessions.
3. Add request rate limiting, CSRF protection, and centralized authorization.
4. Sign endpoint agents and authenticate sensor transport with mutual TLS.
5. Encrypt the database/quarantine at rest and use OS ACLs.
6. Persist traffic baselines and IOC feeds with provenance and TTL.
7. Add signed rule/feed updates and dependency vulnerability scanning.
8. Add centralized, immutable audit export and alert on chain verification
   failures.
9. Independently validate ML training data, feature schema, calibration, drift,
   and false-positive rates.
