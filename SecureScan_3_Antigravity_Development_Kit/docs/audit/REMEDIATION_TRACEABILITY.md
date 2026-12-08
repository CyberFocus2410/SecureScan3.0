# Phase 01.2 remediation traceability

Baseline revision a5b56e632c76540a379eca288a2211658e7553f3. Code and tests are in the isolated codex/phase01-blocker-fixes worktree. G identifies [gap register](GAP_REGISTER.md) findings. IR identifies [independent review](INDEPENDENT_REVIEW.md) findings. Verification references the local test run in the [phase report](../phase-reports/PHASE_01_REMEDIATION.md).

| Finding | Original severity | Root cause | Components | Correction and observed regression evidence | Remaining limitation | Status |
|---|---|---|---|---|---|---|
| G01 / IR-05 | P0 | Broken installer and duplicated paths | Installer and worker build scripts | Verified download path and nonzero errors; 193 sources parsed | Linux release downloads and lock hashes not verified | PARTIALLY_FIXED |
| G02 / IR-06 / IR-12 | P0/P1 | Missing DAST worker and implicit enablement | targets.py, settings, DAST Dockerfile, Compose | Typed default-off, fail-closed path even with flag enabled; defensive gate passed | Dynamic execution and worker lifecycle blocked | BLOCKED |
| G03 / IR-07 | P0 | Host Docker socket and unverified containment | Compose and worker configuration | Removed socket mount; both Compose configs accepted | Effective sandbox, capability and egress controls require a running daemon | PARTIALLY_FIXED |
| G04 / G23 / IR-11 | P0/P1 | Direct outbound HTTP and redirects | targets.py, safe_fetch.py, webhooks.py, database_runtime.py | DNS-only verification through fixed resolver; webhook allowlist and bounded redirect-free client; mock transport tests passed | Live egress, connection-time DNS pinning and remaining callers open. Database probes remain behind the disabled runtime gate. | PARTIALLY_FIXED |
| G05 / G22 / IR-09 / IR-10 | High/P1 | Diagnostics and repository data exposed across capabilities | admin.py, repositories.py, audits.py, 005_repository_access.py, admin UI | Operator bearer check, session grants, audit ownership checks; denial tests passed | Legacy session capabilities, OIDC, project and tenant RBAC unresolved | PARTIALLY_FIXED |
| G06 | High | In-process dispatch fallback and incomplete cancellation | audits.py, audit_worker.py | Production dispatch records failure and returns 503 if Redis/RQ is unavailable. Explicit RQ connection and Redis probe. | RQ, durable dispatch and worker cancellation unverified | PARTIALLY_FIXED |
| G07 / IR-13 / IR-14 | High/P1 | Readiness masks failures and startup installs tools | health.py, main.py | Separate liveness/readiness, sanitized DB 503 test passed; removed startup downloads and scoped automatic schema creation to local SQLite | Pinned Redis/RQ worker checks and deployed migration operations unverified | PARTIALLY_FIXED |
| G08 | High | Artifact ACL and lifecycle incomplete | audit_worker.py, repository access, reports | Stopped persisting raw scanner previews; selected report and repository access tests passed | Existing artifacts, integrity, encryption and retention open | PARTIALLY_FIXED |
| G09 / IR-02 | P0/High | Fabricated PR receipt and missing patch generator | github_pr.py, findings.py | Unavailable results carry empty receipt and route verifies finding ownership. Service regressions passed. | Real provider, verified-patch workflow and actual API write validation blocked | PARTIALLY_FIXED |
| G10 / IR-08 | P0/High | Unverified binary downloads and PATH fallback | install_tools.py, core/tools.py, Dockerfiles, external adapters | Pinned SHA-256 before publishing archive contents; managed executable receipt checks and no unchecked binary download alternatives. Valid, missing, corrupt and tampered fixtures passed. | Upstream hashes, provenance, distro packages and package-manager hashes, licenses and immutable images unverified | PARTIALLY_FIXED |
| G11 / IR-19 | High/P2 | Optional deterministic explanation and mock model metadata | ai_explain.py and target Swarm design | Existing deterministic fallback tests ran | Production model metadata and gateway out of scope | NOT_STARTED |
| G12 | High | Readiness heuristics and unreviewed regulatory inputs | dpdp_controls.py, policies | Removed passes inferred from missing findings and attestations. DPDP fixtures passed. | Legal currency and organizational evidence unverified | PARTIALLY_FIXED |
| G13 | Medium | Recurring monitoring and release policy incomplete | webhooks.py, scheduler.py, CI | Hardened webhook delivery only | Scheduling, signed delivery receipts and release gates pending | PARTIALLY_FIXED |
| G14 / IR-16 | High/P1 | Host Python environment drifts from project pins | requirements.txt, host runtime | Checked dependencies, pip consistency exit 1, RQ and WeasyPrint absent locally | Compatible isolated environment and infrastructure availability required | BLOCKED |
| G15 | Medium | esbuild access under restricted Windows checkout | frontend build setup and changed UI | Type-check and runner-loader Vite build exit 0; default loader exit 1 | Standard build and browser journeys in supported runner pending | PARTIALLY_FIXED |
| G16 | High | Repository ownership and full intake boundaries incomplete | repositories.py, audits.py, repo_upload.py | Repository grants for registered and uploaded repos; cross-session deny tests passed | Full archive, worker intake and access lifecycle unverified | PARTIALLY_FIXED |
| G17 | Review blocker | Independent decision needed for baseline | Phase 01.2 worktree and kit | Local isolated branch and evidence delivered | Independent review of this patch and clean runner required | BLOCKED |
| G18 | High | Scanner results and capability reports conflate coverage and availability | normalization.py, security_controls.py, adapters, audit worker | Fail/timeout evidence separation and internal source labels. Scanner and mapping selections passed. | Positive attestations and complete execution/version coverage open | PARTIALLY_FIXED |
| G19 / IR-01 | P0 | Client proof bypasses ownership challenges | targets.py, API schemas, HomePage.tsx | Server DNS TXT verification requires explicit target-scoped unexpired challenge. False proof, absent challenge, mismatch, expiry and fixture success tests passed. | Live resolver and org/project scope unavailable. No active grant is issued. | PARTIALLY_FIXED |
| G20 / IR-03 | P0 | Scanner support or absence of findings marked evidenced pass | security_controls.py, dpdp_controls.py | Missing explicit evidence becomes NOT_VERIFIED; timeout/error paths surface error. Control and DPDP selection passed. | Positive per-control verification and legacy reports still need review | PARTIALLY_FIXED |
| G21 / IR-04 / IR-15 | P0/P1 | Built-in findings and CLI presence misattributed | normalization.py, adapters, audit worker, tool_doctor.py | Preserve built-in names and avoid reporting unimplemented adapters as active. Internal IaC provenance fixture passed. | Legacy reports, real tool executions and exact runtime versions unverified | PARTIALLY_FIXED |
| G24 / IR-20 | P3 | Boot-time schema check and mock-only success paths | test_migrations.py, test_health.py, PR and API tests | Alembic chain, 26 mapped tables/columns, grant backfill, data preservation, downgrade and re-upgrade passed. Negative PR and readiness tests passed. | Full backend suite and pinned integrations unverified | PARTIALLY_FIXED |
| IR-17 | P2 | Broad CORS and manual trusted forwarding assumption | config.py, main.py, rate_limit.py | Explicit CORS origins by default and ASGI-reported client identity | Trusted proxy deployment and browser coverage unverified | FIXED_BUT_UNVERIFIED |
| IR-18 | P2 | Version probe failure presented as installed; enum fallback can mislabel | core/tools.py, findings.py | CLI probe failure returns unavailable | Corrupt historical enum handling still open | PARTIALLY_FIXED |

## Phase 01.2B delta

- G01, G10, G21 / IR-04, IR-05, IR-08, IR-15. Six published Linux x86-64 digests corrected. Gitleaks and TruffleHog passed clean fixture invocations in a network-disabled container. Optional and unmatched tools remain outside the default installer.
- G04, G23 / IR-11. Pinned destination IP and preserved TLS identity for the shared HTTP path. Disabled runtime paths stop before network operations. Git/OS egress boundary remains a deployment requirement.
- G05, G16, G22 / IR-09, IR-10. Same public URL creates session-specific repository metadata. Cross-session findings, remediations and artifacts plus expired artifacts covered. Existing historical grant backfill preserved.
- G06, G07, G14, G24 / IR-13, IR-14, IR-16, IR-20. Actual PostgreSQL round-trip and foreign-key parity, Redis/RQ transport, loopback API readiness, and clean Windows pip check passed. Queued cancellation prevents execution. Active-job termination remains Phase 03.
- G08, G12, G18, G20 / IR-03. Historical evidence is labeled without rewriting artifact bytes. Current pipeline tag denotes provenance only.
- G02, G03, G09 / IR-02, IR-06, IR-07, IR-12. Active assessment and GitHub writes remain intentionally unavailable. No privilege relaxation or deployment.
- G15. Default Vite build passed when the filesystem restriction was removed. No real browser journey was run.
- G17. Independent acceptance remains required. The tracker stays BLOCKED.

See the [completion report](../phase-reports/PHASE_01_REMEDIATION_COMPLETION.md) and [per-test inventory](PHASE_01_2B_TEST_INVENTORY.md) for the actual outcomes.

## Final independent verification

| ID | Verified result | Acceptance state |
|---|---|---|
| FR-01 | Protected namespace probe exits 1. Static ingress, worker bootstrap and hosted/development alternatives remain reachable by source review. | Open |
| FR-02 | Normalization failure fixture passes. Worker exception branch omits failure from the aggregation input. CI gate lacks a coverage requirement. | Open |
| FR-03 | Standalone pinned Gitleaks and TruffleHog fixtures pass. OSV run label and default historical finding attributes remain inaccurate by source review. | Open |
| FR-04 | PostgreSQL rejected downgrade transactionally. SQLite preserved duplicate rows but committed 007 to 006 and lost the foreign key before rejection. | Open |
| FR-05 | Real control-plane readiness checks passed for healthy, missing-worker and unavailable-Redis conditions. Isolation remains outside readiness. | Open |

See the [final source review](FINAL_BASELINE_REVIEW.md) for original IR/G dispositions, the [execution boundary](BASELINE_SECURITY_BOUNDARY.md) for guard behavior, and the [final acceptance report](../phase-reports/PHASE_01_FINAL_ACCEPTANCE.md) for the gate decision.

## Phase 01.5 verification

- FR-01 / G01, G02, G07. Fail-closed ingress, upload and worker. Actual stale RQ delivery recorded refusal. Hosted and development alternatives are disabled.
- FR-02 / G18, G20, G21. Actual orchestration tested with mocked adapters. Persisted mandatory coverage blocks incomplete and historical CI decisions.
- FR-03 / G20, G21. Internal advisory run attribution, unknown historical metadata, historical API and exports verified with fixtures. Original artifact bytes preserved.
- FR-04 / G07. Disposable SQLite and PostgreSQL rejected incompatible downgrade without partial schema change.
- FR-05 / G01, G07. Health contract separates readiness and capability. Both migrated evidence indexes verified on SQLite and PostgreSQL.

[Phase 01.5 closure and verification scope](FR_BLOCKER_CLOSURE.md)

## Phase 01.7 invariant evidence

- INV-01 / FR-01. Source-service and DPDP historical-read boundaries, actual stale RQ refusal, no active assessment.
- INV-02 / FR-02. Versioned applicability, same-audit evidence references and SBOM parser evidence verified in worker/CI fixtures.
- INV-03 / FR-03. Shared classification across scanner API, regenerated reports and Audit Progress. Historical status and artifact bytes retained.
- FR-04 / FR-05. Disposable database rollback and existing health regressions passed. No migration or health infrastructure redesign.

[Commands and outcomes](PHASE_01_7_REGRESSION_RESULTS.md)
