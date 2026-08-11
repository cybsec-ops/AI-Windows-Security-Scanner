# Production hardening implementation matrix

This document records the assessed baseline on branch `codex/production-hardening`.
External capabilities are never considered operational without a successful configured
health check.

| Area | Existing component | Required change / files | Principal risk | Verification / definition of done |
|---|---|---|---|---|
| Dashboard workspaces | `gui/`, summary/events/alerts APIs | Replace the generic workspace with API-backed endpoint, network, intelligence, analysis, quarantine, response, reports, users, integrations, and settings views (`gui/*`, `edr_ai/api.py`) | Invented metrics or UI-only authorization | Deterministic API/browser tests; every view has loading, empty, error, evidence, and role-aware actions |
| Identity and RBAC | Optional shared `EDR_API_TOKEN` | Versioned user/session/token schema, centralized permission policy, Argon2id local login, revocation, lockout, TOTP, bootstrap command (`auth.py`, migrations, API, CLI) | Account takeover, privilege escalation | Authentication, session, token-hash, lockout, MFA, and complete RBAC matrix tests |
| OIDC | None | Authorization Code + PKCE adapter, discovery/JWKS validation, strict issuer/audience/state/nonce, explicit recovery mode (`oidc.py`, config/API) | Token substitution, silent fallback | Mock-IdP tests only; fail closed; audit success and failure |
| Browser/API security | Some CSP/no-store/body cap | CSRF, secure cookies, CORS allow-list, rate limits, correlation IDs, headers, structured errors, trusted proxy/TLS configuration (`api.py`, config, proxy example) | CSRF, brute force, cache leakage, spoofed client IP | API tests for every boundary and mutation verb |
| Threat intelligence | Manual normalized indicator import/match | Disabled-by-default TAXII, MISP, OpenCTI and generic feed clients with checkpoints/retry/provenance (`integrations/`, schema/API/UI) | Secret leakage, SSRF, stale/untrusted intel | Local mocked HTTP fixtures; genuine health check required for `Configured and verified` |
| YARA | Built-in Python predicates only | Signed package staging/activation/rollback and optional `yara-python` adapter (`yara_adapter.py`) | Untrusted rules, scan DoS | Ed25519, expiry, hash, compile, timeout, and rollback tests; missing engine is `Degraded` |
| Antivirus | None | Provider-neutral interface, Defender and optional ClamAV adapters (`antivirus.py`) | Shell injection; false clean result | Mocked command execution; unavailable is never clean |
| PCAP | Metadata DoS detector only | Bounded offline PCAP/PCAPNG metadata parser with redaction and no payload retention (`pcap.py`) | Sensitive payload retention, resource exhaustion | Harmless generated fixtures; size/time/packet bounds |
| Remote sandbox | None | Explicitly configured remote interface and confirmation workflow (`sandbox.py`) | Executing/uploading untrusted samples | Mock provider tests; default `Not configured`; never local execution |
| Firewall response | None | Preview/approval/expiry/rollback adapter with allow-list and management-network safeguards (`firewall.py`) | Host/network lockout | PowerShell runner mocked in all tests; automatic blocking disabled |
| Quarantine | Plain file move and hash | Envelope AES-256-GCM, protected key provider, atomic writes, versioned metadata, collision-safe preview/restore (`quarantine.py`, migration) | Evidence disclosure/loss, key co-location | Encryption, integrity, interruption, restore, and rotation tests |
| Audit anchoring/WORM | Local SHA-256 chain | Signed checkpoints, protected signing key, retry queue and externally verified sink status (`audit_anchor.py`, migration) | Undetected local tampering, false WORM claim | Signature/conflict/retry tests; local files never reported immutable |
| Retention | Log rotation only | Category policies, legal holds, atomic compressed archives/manifests, batching/WAL/vacuum/dry-run (`retention.py`, CLI) | Evidence destruction | Preview exact records; legal-hold and active-case preservation tests |
| Docker | Root, single-stage image | Multi-stage pinned build, non-root, explicit volumes, healthcheck, read-only guidance (`Dockerfile`, `.dockerignore`, docs) | Excess privilege, secrets in layers | Static validation; build/test/health/SBOM/scan only when tooling exists |
| Browser tests | None | Playwright deterministic fixtures and role/state/responsive scenarios (`tests/browser/`) | Regressed authorization or inaccessible UI | Execute only with installed browser; otherwise explicitly blocked |
| Load/resilience | None | Bounded loopback harness for ingestion, pagination, contention and recovery (`tests/load/`) | Accidental external load | Refuse non-loopback targets; report percentiles/errors/throughput |
| Dependency/code security | Broad ranges, no workflow | Pin direct runtime dependencies and add audit/static/secret checks (`requirements*.txt`, scripts/docs) | Supply-chain and injection defects | Repeatable audit commands; major upgrades require full suite |
| Windows service/installer | Validation-only `installer.ps1` | Separate service entry, validation/plan/log/rollback scripts, least-privilege guidance, signing/verification scripts | Privileged overwrite, unsafe quoting | PowerShell AST and non-mutating validation tests; install/sign remain blocked without approval/certificate |
| Sysmon | Bundled binaries and direct event read | Hash + Authenticode Microsoft signer validation command, bounded collection/privacy status (`scripts/validate_sysmon.ps1`, collector/docs/API) | Running tampered privileged binary, privacy overcollection | Validation only; never execute/install without explicit authorization |
| Database compatibility | `CREATE TABLE IF NOT EXISTS` | Transactional, idempotent versioned migrations and status/backup/rollback policy (`migrations.py`, tests) | Evidence reinterpretation/loss | Upgrade tests from baseline schema; no destructive migration without backup |
| Reporting and status language | `/api/health` says `healthy` without evidence | Evidence-backed component states from the mandated vocabulary (`operations.py`, API/UI) | False assurance | Tests assert exact state and evidence fields |

## Increment order

1. Establish migrations, identity/RBAC, audit attribution, HTTP protections, and
   evidence-backed status vocabulary.
2. Connect all dashboard workspaces to authorized APIs and real stored evidence.
3. Add disabled-by-default provider/response adapters and encrypted quarantine.
4. Add retention, audit anchoring, packaging, Sysmon validation, and operational CLI.
5. Complete unit/integration/browser/load/security testing and only report checks that
   actually ran.

Production deployment remains blocked until an operator supplies protected secrets,
TLS certificates, IdP/provider configuration, audit-anchor infrastructure, a trusted
code-signing certificate, and completes an independent security review.
