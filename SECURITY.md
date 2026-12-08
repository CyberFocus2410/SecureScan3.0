# SECURITY.md — Vulnerability Disclosure & Incident Response

## Vulnerability Disclosure Policy
- **Scope:** SecureScan 3.0 control plane, execution boundary, CLI (`securescan.py`), and official Docker images.
- **Reporting:** Report suspected vulnerabilities privately to the security maintainers with reproduction steps, affected commit/version, and impact assessment. Do not publicly disclose zero-day issues before coordinated remediation.
- **Safe Harbor:** Good-faith security research adhering to target ownership and non-destructive testing boundaries will not be pursued.

## Incident Response Runbook
1. **Contain:** Activate Swarm kill-switch (`SwarmQuotaManager`), revoke active agent delegations (`DelegationPolicy.revoke`), and pause Sentinel monitoring enrollments if automated tooling is involved.
2. **Isolate & Preserve Evidence:** Verify `TeardownLedger.verify_chain()` and `EvidenceStore.verify_chain()` integrity; export tamper-evident audit logs via `AuthorizationAuditEventModel`.
3. **Rotate Credentials:** Immediately revoke compromised `AuthenticatedSessionModel` rows and rotate OIDC/GitHub App/secret-store credentials (`H-001`, `H-008`).
4. **Restore & Verify:** Restore from encrypted backup and run automated integrity + hash-chain verification before resuming traffic.
