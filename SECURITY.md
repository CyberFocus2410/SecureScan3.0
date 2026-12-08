# Security Policy — SecureScan 3.0

SecureScan is a security assessment platform, so we take reports about its own security seriously.
Thank you for helping keep SecureScan and its users safe.

> **Status:** SecureScan 3.0 is a pre-release project. It has not been independently security-assessed or
> penetration-tested. Please read [Known limitations](#known-limitations) before relying on it.

## Supported versions

| Version | Status | Security fixes |
| ------- | ------ | -------------- |
| 3.0.x (release candidate / `main`) | Active development | :white_check_mark: |
| 2.x | Legacy | :x: Upgrade to 3.0 |
| < 2.0 | Legacy | :x: |

Only the latest commit on `main` and the most recent tagged 3.0 release receive fixes.
Update this table whenever a release is tagged.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a security problem.**

Use one of these private channels:

1. **GitHub private vulnerability reporting (preferred):** go to the repository's **Security** tab, then
   **Report a vulnerability**.
2. **Email:** `security@YOUR-DOMAIN` (replace with your real address before publishing).
   If you want to encrypt your report, ask for a public key in a first message that contains no details.

### What to include
- A clear description and the **impact** (what an attacker could do).
- The affected component, version or commit SHA, and your environment.
- **Step-by-step reproduction**, ideally with a minimal proof of concept.
- Whether it requires authentication, a particular role, or a particular tenant setup.
- Any logs or screenshots, with **real secrets and personal data removed**.

You do not need a complete fix or a CVSS score. A partial report is better than none.

## What to expect from us

These are targets for a small team, not contractual guarantees:

| Step | Target |
| ---- | ------ |
| Acknowledge your report | within **3 business days** |
| Initial assessment (accepted, needs info, or declined, with reasons) | within **10 business days** |
| Status updates while we work on it | at least every **14 days** |
| Fix for confirmed Critical/High issues | as fast as we can verify safely; we aim for **30 days** |
| Fix for Medium/Low issues | planned into a normal release |

If we accept the report, we will confirm the severity, develop and test a fix (with a regression test),
and agree a disclosure date with you. If we decline it, we will explain why. You are welcome to disagree
and send more evidence.

## Coordinated disclosure

- We ask for up to **90 days** from your report before public disclosure, or until a fix is released,
  whichever comes first. We will tell you if we need longer and why.
- We publish a security advisory (and request a CVE where appropriate) when a fix ships.
- We credit reporters in the advisory unless you prefer to stay anonymous.
- We do not currently run a paid bug bounty. We are happy to give credit and thanks.

## Scope

**In scope**
- SecureScan 3.0 control plane, execution boundary, CLI (`securescan.py`), and official Docker images.
- Authentication and sessions: OIDC flow, cookies, CSRF, session fixation, token handling.
- Authorization and tenancy: privilege escalation, IDOR, **any cross-organization or cross-project access**.
- Sandbox and execution isolation: escape, host or cross-tenant file access, egress/SSRF bypass,
  resource-limit bypass.
- Repository ingestion: path traversal, zip-slip, symlink escape, decompression bombs.
- Evidence integrity: tampering with findings, digests or the evidence chain; fabricated "Pass" results.
- Secret exposure in logs, reports, exports, prompts, API responses or storage.
- AI agent gateway: prompt injection that changes tools, scopes or credentials; agent self-escalation;
  approval bypass in remediation.
- Report, SARIF, CycloneDX and SPDX export flaws (injection, data leakage).
- Vulnerable dependencies with a demonstrable impact on SecureScan.

**Out of scope**
- Findings that SecureScan reports about *your own* applications (those are product output, not SecureScan vulnerabilities).
- Denial-of-service through volumetric traffic, or social engineering of maintainers or users.
- Issues that need physical access, a compromised host, or an already-malicious administrator.
- Missing best-practice headers or settings with no demonstrable security impact.
- Automated scanner output submitted without a working proof of concept.
- Third-party services or deployments we do not operate. Report those to their owners.
- Intentionally disabled features: engines marked `unavailable` or `fixture_only` in the capability registry
  are not expected to execute. A bypass that makes one execute **is** in scope.

## Rules for good-faith research

Please:
- Test only against **your own local or self-hosted instance**, or an instance whose owner has given you written permission.
- Use test accounts and test data. Do not access, modify, or keep other people's data. If you encounter
  real data, stop, tell us, and delete it.
- Do not perform denial-of-service, spam, or high-volume load testing.
- Do not run intrusive scans against infrastructure you do not own.
- Give us reasonable time to fix the issue before disclosing it.

We will not pursue action against researchers who follow this policy in good faith. This statement is not
legal advice and does not authorise access to systems you do not own or have permission to test.

## Incident Response Runbook

1. **Contain:** Activate Swarm kill-switch (`SwarmQuotaManager`), revoke active agent delegations (`DelegationPolicy.revoke`), and pause Sentinel monitoring enrollments if automated tooling is involved.
2. **Isolate & Preserve Evidence:** Verify `TeardownLedger.verify_chain()` and `EvidenceStore.verify_chain()` integrity; export tamper-evident audit logs via `AuthorizationAuditEventModel`.
3. **Rotate Credentials:** Immediately revoke compromised `AuthenticatedSessionModel` rows and rotate OIDC/GitHub App/secret-store credentials (`H-001`, `H-008`).
4. **Restore & Verify:** Restore from encrypted backup and run automated integrity + hash-chain verification before resuming traffic.

## Known limitations

So you can focus your effort and judge our claims fairly:

- SecureScan 3.0 has **not** been independently assessed or penetration-tested.
- Scanner and assessment engines are **disabled by default** and are activated individually only after
  isolation checks pass. Production-grade container isolation (for example gVisor or Firecracker) must be
  verified in your own environment before activation.
- Accuracy figures (precision, recall) in project documents are labelled with the dataset they were
  measured on; fixture-based figures are not independent benchmarks.
- Compliance output (DPDP, CERT-In, GDPR and others) is technical evidence mapping. It is **not** a legal
  opinion or a certification.
- SecureScan can assess itself, but that does not replace independent verification.

## Security practices we follow

- Default-deny authorization with verified resource ownership; tenant isolation tests.
- Secrets are redacted at parser boundaries and never committed (`.env.example` only).
- Dependency and secret scanning (for example `pip-audit`, `npm audit`, OSV, Gitleaks) as part of verification gates.
- Every work package is reviewed by a separate reviewer, and fixes ship with regression tests.
- Accepted checkpoints and historical evidence are preserved, not rewritten.

## Handling of secrets found in this repository

If you find a credential, token or private key in the repository or its history, please report it
privately through the channels above rather than using or sharing it. We will rotate it and confirm.

## Questions

For non-sensitive security questions, open a GitHub Discussion. For anything sensitive, use the private channels above.

*Last reviewed: 2026-12-08*
