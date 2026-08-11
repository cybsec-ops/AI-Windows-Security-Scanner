# Security and response model

The default trust boundary is one local workstation. The HTTP service binds only
to loopback. Versioned identity tables, hashed sessions, Argon2id password support,
CSRF checks, centralized Administrator/SOC Analyst/Read-only permissions, bounded
rate limiting, exact CORS origins, correlation IDs, and browser security headers
are implemented. Local password login fails closed when Argon2id is unavailable.
The legacy environment token remains an administrator-equivalent recovery
compatibility bridge and is a documented limitation; do not use it as the normal
production identity mechanism.

Input size, types, event fields, IP addresses, ports, paths and scores are
validated. Database operations use parameters. Static paths are resolved below the
web root. Scan API paths are constrained to the authorized repository. API results
are bounded. Logs redact common secret fields and escape control-line characters.

Audit records form a SHA-256 hash chain. This detects modification but is not
equivalent to externally anchored/WORM storage. Export or anchor audit hashes to an
independent system for production evidence integrity.

Quarantine currently uses random storage names, SHA-256 metadata, restricted permissions
where supported, integrity verification before restore, collision refusal and
explicit confirmation. It moves rather than encrypts content; production
deployments must treat it as `Degraded` until the planned envelope-encryption
migration is implemented. High-impact firewall,
process termination and endpoint isolation are intentionally not automated.

Secrets must be supplied by process environment, OS credential store or a secret
manager. Never log or commit them. Telemetry collection should minimize personal
data, avoid full command lines where policy prohibits them, and apply retention
appropriate to local law and organizational policy.
