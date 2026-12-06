# Acceptance Criteria

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Release requires actual tests for E01–E24 and A01–A24, all seven modes, 13 reviewed framework categories, three deployment editions, UI/API contracts, security controls and operational runbooks. Acceptance targets in blueprint are measured on defined fixtures, not guarantees. Mandatory failure blocks; mandatory unknown/error blocks readiness as insufficient evidence; no score overrides blocker. Independent audit, privacy/legal review, license review and restore drill required. Record PASS/FAIL/BLOCKED with artifact, command, revision and reviewer. No phase passes on placeholder code, mocks alone, skipped tests or unreviewed claims.

## Governing blueprint extracts

### Benchmark and acceptance criteria

| Metric | Proposed target |
|---|---|
| Vulnerability precision | At least 95% on selected benchmarks |
| Vulnerability recall | At least 90% on supported categories |
| Known functional failure detection | At least 95% |
| Build failure classification | At least 95% |
| Duplicate reduction | At least 80% |
| False-positive reduction | At least 30% relative to baseline |
| Finding provenance | 100% for validated findings |
| Retest correctness | At least 95% |
| Accepted agent output schema validity | 100% |
| Required release-gate correctness | 100% on defined fixtures |
| Unauthorized executions, cross-tenant leaks, raw credential leaks, unsupported compliance claims, fabricated results | Zero observed in defined tests |

Use OWASP Benchmark, Juice Shop, WebGoat, crAPI, controlled APIs and database fixtures, known vulnerable and clean samples, broken builds, synthetic personal data and isolated load tests. Compare individual scanners, aggregation, single-agent AI, Swarm, Swarm+Atlas and complete SecureScan. Publish reproducible configurations, coverage, results, uncertainty and failures. These are targets, not attained results.

Research direction: Evidence-Grounded Multi-Agent Application Assurance with Cross-Domain Remediation Verification and Regulatory Intelligence.

### Gateway — release readiness

Mandatory gates cover build, functional tests, security, API contracts, database configuration, performance thresholds, credentials and applicable privacy controls. Decisions: Ready within assessed scope; Conditionally ready (approved residual risks); Blocked (mandatory failure); Insufficient evidence. Critical failures cannot be averaged away by favorable scores. Integrate with CI/CD and maintain exception approval history. Report dimension-specific results and evidence coverage, not a universal security percentage.

### Production security

Mandatory controls: MFA, secure sessions, project/organization RBAC, tenant isolation, SSRF protection and DNS/egress restrictions, explicit scope authorization, disposable execution environments, CPU/RAM/storage/network/runtime budgets, archive validation and filesystem containment, short-lived scoped credentials, prompt-injection defenses, encryption, tamper-evident audit logs, rate limits and quotas, retention/deletion, pinned tool images, backup and verified restore. No host Docker socket in untrusted workers, raw secrets in reports or model prompts, unsafe fallback, unrestricted third-party scanning or automatic production patch deployment. Use read-only database connectors and synthetic staging data for mutation tests. Provider key verification requires permission and supported APIs. Load tests require verified ownership, approved endpoints and workload, independent traffic budgets, cancellation and abort thresholds; prefer staging.
