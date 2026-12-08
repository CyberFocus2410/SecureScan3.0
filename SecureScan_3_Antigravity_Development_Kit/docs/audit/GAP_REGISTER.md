# Phase 01 gap register

Revision `a5b56e632c76540a379eca288a2211658e7553f3`. Severity expresses likely product or release impact. Findings marked **source** are code or configuration observations. Runtime impact is Not Verified unless a test is noted. See the [capability matrix](CAPABILITY_MATRIX.md) for uncovered functional scope.

| ID | Priority and evidence | Impact | Required evidence for closure | Proposed lead |
|---|---|---|---|---|
| G01 | Blocker, reproduced. Tracked parse fails at `backend/scripts/install_tools.py:132`; `backend/build.sh` references it. | Installer-dependent builds have a source-level failure. Installer was not invoked. | Parse all shipped Python, then validate the installer in a reviewed, isolated environment against known artifacts. | Build engineering |
| G02 | Blocker, source. `infrastructure/docker/dast-worker.Dockerfile:70` invokes `app.workers.dast_worker`, which has no module at this revision. `DAST_ENABLED` in root Compose has no typed settings field. | Service wiring and operator control cannot be trusted from manifests. | Validate supported deployment wiring and verify default-disabled policy and configuration propagation through defensive acceptance checks. | Runtime and security |
| G03 | Blocker, source. `infrastructure/compose.yaml:71` mounts the host Docker socket. Hosted/subprocess backends in `app/sandbox/` operate with weaker process boundaries than a dedicated disposable runner contract. | Untrusted input processing relies on the deployment's actual containment. | Canonical supported deployment, reviewed isolation and egress design, bounded resources, and independent containment validation. | Security/platform |
| G04 | Blocker, source. Target ownership checks in `app/services/targets.py` use direct fetch paths with automatic redirects. `app/core/safe_fetch.py` exists. Egress is not centrally enforced across all outbound paths. | Verification and network scope require common policy across confirmation, execution and callbacks. No live reproduction performed. | Review browser, DNS, HTTP and webhook boundary enforcement including redirects, resolver behavior, proxies and actual connection destinations. | Security/platform |
| G05 | High, source with narrow positive baseline. `app/core/session.py` accepts UUID capability headers, `frontend/src/services/api.ts` stores browser session state, `app/api/v1/admin.py` has no route-level authorization, and `app/main.py` includes broad origin patterns. | Legacy session checks passed for audit access. Admin authorization, organization membership, tenant-scoped endpoint and artifact rules remain unresolved. | Reviewed endpoint/resource permissions and session policies, evidence for identity and tenant isolation, and a deployment-specific CORS inventory. | Identity and frontend |
| G06 | High, source. `app/core/rate_limit.py` is process-local and treats forwarded identity as input. `app/api/v1/audits.py` uses Redis/RQ or in-process fallback, marks cancellation in DB, and exposes polling. | Worker termination, hard quotas, restarts, duplicate dispatch and limits across replicas remain unverified. | Semantics for dispatch durability, leases, idempotency, real cancellation, reconnectable events and trusted-proxy-aware quotas. | API and execution |
| G07 | High, source. `app/main.py` creates DB tables at import and can bootstrap tools at startup. `app/api/v1/health.py` reports Redis configured and returns overall OK even when DB probe reports an error. | Startup configuration, migrations and readiness can disagree with actual worker dependencies. | Migration-owned deployment schema, no unreviewed runtime tool downloads, and separate liveness/readiness checks for required services. | API and SRE |
| G08 | High, source. Existing evidence models, redaction and normalization coexist with report file output and worktrees. Complete artifact ACL, encryption, integrity, retention and deletion controls were not found. | Sensitive source and evidence require a lifecycle that holds across copies, reports, workers and backup. | Trace provenance and artifact authorization end to end. Test retention/deletion and restore. Review output limits and redact at each trust boundary. | Evidence/data governance |
| G09 | High, source. `app/services/github_pr.py` synthesizes a success result in the configured-credential path without a GitHub request. | A user could rely on a reported PR that does not exist. | Explicit unavailability when an integration is missing, and actual scoped provider receipt before showing success. Human approval and independent verification remain required. | Integrations/Resolve |
| G10 | High, source plus environment observation. `tools.lock` has declared hashes, while `app/core/tools.py` can download tools without using those manifest hashes. Images are tag-based. Project licensing is unresolved. | Build provenance, scanner reproducibility and redistributable editions remain open. | Approved license/SBOM review and attributable artifacts with verified checksum or digest enforcement, plus a reproducible build. | Build, security and legal |
| G11 | High, source. `app/services/ai_explain.py` and `ai_analyst.py` cover explanation and heuristics. No production gateway or bounded agent runtime was found. | No provider-boundary, typed task, retrieval, provenance or privacy evidence for any Swarm role. | Reviewed agent capability and model data policies, offline task-level evaluations with evidence provenance and safe tool boundaries. | AI and security |
| G12 | High, fixture and source. `policies/`, `app/dpdp/` and `app/services/penalties.py` provide selected readiness and ceiling calculations. | Static evidence and policy-as-of dates need legal validation. Severity and statutory maxima cannot establish an expected liability or incident loss. | Reviewed official sources and policy effective dates, framework applicability/organizational evidence, and independently checked risk assumptions. | Privacy/legal and risk |
| G13 | Medium, source. `app/services/scheduler.py`, `webhooks.py`, `app/cli/ci_gate.py` and the GitHub workflow provide partial Sentinel/Gateway functionality. | Continuous duties, durable delivery, audit exceptions and mandatory unknown outcomes remain unverified or absent. | Scope-bound scheduling, persisted observations/delivery, policy history and gate cases for failure and insufficient evidence. | SRE and release |
| G14 | High, observed environment. Docker daemon absent. Pinned Python runtime differs from host and `pip check` fails. RQ and WeasyPrint metadata absent. | Existing successful local tests cannot validate isolated scanner, PostgreSQL/Redis, pinned worker or alternate renderer behavior. | Repeat on reviewed fixture runner with a clean locked environment and retained evidence for dependency, migration, worker and rendering paths. | QA and build |
| G15 | Medium, observed and source. Default frontend build loader failed in restricted Windows environment. Runner loader succeeded. Nine routes and poll-based progress exist. | Standard build reproducibility and browser support need evidence. Required 3.0 journeys and dashboards have no broad end-to-end coverage. | Rerun standard build in reviewed CI, capture browser journeys and permission outcomes on real backend data. | Frontend and QA |
| G16 | High, source. Legacy quota/ownership/verification and upload cap logic exists across `app/api/v1/`, `app/services/repo_upload.py`, `github_import.py` and `targets.py`. | Real worker intake, archival lifecycle and authorization across imported repositories and runner storage remain unverified. | Defensive local corpus of valid, oversized and rejected archives, cleanup and artifact boundaries under retry, quota and cancellation. | API and security |
| G17 | Review blocker. Kit and audit are local working files on the original checkout. No independent reviewer decision or reviewed feature branch is recorded. | Audit delivery exists and the Phase 01 gate remains open. | Human review of evidence, disposition of G01–G16, and approved placement of the audit package on a reviewed branch. | Repository owner |
| G18 | High, source. `backend/app/scanners/base.py`, `app/services/normalization.py` and `app/workers/audit_worker.py` provide existing scanner glue. | The catalog outpaces dedicated runtime adapters and cross-engine outcomes. Different evidence interpretations can misstate coverage. | Versioned adapter contracts and tested separation of no findings, unsupported, timeout, parse error, partial coverage and successful assessments. | Engine platform and QA |
| G19 | Blocker (P0), source (Phase 01.1). `backend/app/services/targets.py:142-157` auto-verifies target ownership when `mock_proof` is `None`, `{}`, `{"verified": true}`, or `{"attestation": "self_attested"}`. | Complete ownership-verification bypass in production via `POST /api/v1/targets/{target_id}/verify`. | Remove auto-attestation and `mock_proof` bypass; require verified DNS TXT or HTTP well-known proof (with `safe_fetch`), plus negative tests. | Security/platform |
| G20 | Blocker (P0), source (Phase 01.1). `backend/app/services/security_controls.py:132-223` awards `PASS_EVIDENCED` when `is_supported` is `True` and zero findings exist, regardless of scanner execution/failure. | False compliance/security pass claims on unscanned or failed-scanner targets. | Require `COMPLETED` scanner run and supporting evidence before awarding `PASS_EVIDENCED`; otherwise emit `NOT_VERIFIED` or `ERROR`. | Engine platform and QA |
| G21 | Blocker (P0), source (Phase 01.1). `backend/app/services/normalization.py:168-177` re-labels internal `iac_config.py` findings as `hadolint`, `zizmor`, and `checkov`; `tool_doctor.py:201-376` reports unimplemented adapters as operational. | Misleading tool provenance and false readiness reporting for 10 of 15 `tools.lock` tools that lack adapters. | Preserve true internal engine/tool provenance; report unimplemented adapters accurately as absent/unavailable. | Engine platform |
| G22 | High (P1), source (Phase 01.1). `backend/app/api/v1/repositories.py:22,133-143` lacks session enforcement on `POST` and `GET /{repo_id}`. | Cross-session repository metadata enumeration (`repo_id` IDOR). | Enforce `session_id` ownership on repository endpoints and add cross-session denial tests. | Identity and API |
| G23 | High (P1), source (Phase 01.1). `backend/app/scanners/database_runtime.py:161` and `backend/app/services/webhooks.py:68` use direct `httpx` calls bypassing `app/core/safe_fetch.py`. | Unbounded outbound SSRF exposure on runtime DB probes and webhook delivery. | Route all outbound HTTP calls through `safe_fetch` / `assert_safe_target_url` with redirect blocking. | Security/platform |
| G24 | Low/Medium (P3), source (Phase 01.1). `test_migrations.py` tests `create_all` (14/25 tables) instead of Alembic; `test_health.py` and `test_step12_risk_intel_fix_pack.py` skip failure/production paths. | Tests pass without validating migrations, readiness failures, or real PR/worker paths. | Rewrite `test_migrations.py` to test Alembic on all 25 tables and add negative/failure-path tests. | QA |
| G25 | **Remediated in Phase 01.17** (pending independent closure). Conflicting root `package.json` vs `package-lock.json` `packages[""]` scope (`dependencies` vs `optionalDependencies`) and lock-slot flag contradictions. | Required dependencies could be downgraded to `optional` with current assurance. | Implemented `_reconcile_root_declarations`, `_reconcile_root_slots`, `_clear_scopes`, and `npm-scope-reconciliation-v1`; 11/11 Phase 01.16 probes and 168 targeted cases passed. | Supply-chain / QA |
| G26 | **Remediated in Phase 01.19** (pending independent closure). Empty/empty-map `package.json` reconciliation bypass, absent-manifest `scope_validation` grant, and `greenlet` missing from `backend/requirements.windows.lock`. | Empty/absent manifests could obtain current SBOM assurance; `pip check` exited 1 (`SQLAlchemy==2.0.36` requires `greenlet`). | Enforced manifest-presence reconciliation (`npm-scope-reconciliation-v2`), withheld `scope_validation` on lockfile-only inventories, pinned `greenlet==3.1.1` in `requirements.windows.lock` (`pip check` exit 0); 180 targeted & 338+338 full safe-suite cases passed. | Supply-chain / QA |

## Review boundary

The register reports defensive design and release risks. No public or private target, credentials, hosted environment, isolated lab image, provider account or production service was assessed. No application fixes, infrastructure changes, PR or deployment were made. Closure evidence should be recorded per item with a revision, scope, outcome and reviewer.

## Phase 01.2 dispositions

Original audit severities above remain historical. See the [remediation traceability register](REMEDIATION_TRACEABILITY.md) for evidence and remaining work on each finding. Phase 01 stays BLOCKED.

## Phase 01.2B verification update

The original findings remain historical. Scratch PostgreSQL and Redis/RQ, local API startup, 147 backend fixture cases, the Windows wheel set and the default Vite build have new evidence. The production gate remains BLOCKED by independent review, incomplete full-stack isolation, unavailable active/PR capabilities and unresolved release checks. See the [completion report](../phase-reports/PHASE_01_REMEDIATION_COMPLETION.md).

## Final Phase 01.3?01.4 disposition

The baseline gate remains **BLOCKED**. [Independent source findings and exit tests](FINAL_BASELINE_REVIEW.md) document the following open items.

- **FR-01** intersects G01, G02 and G07. Static dispatch and worker entry are enabled without isolated execution proof. DAST refusal remains in force.
- **FR-02** intersects G18, G20 and G21. Worker failures and mandatory CI coverage can be underreported.
- **FR-03** intersects G20 and G21. OSV run outcome and legacy finding provenance can overstate evidence.
- **FR-04** intersects G07. A rejected SQLite downgrade can remove the audit-target foreign key before rejection.
- **FR-05** intersects G01 and G07. Control-plane readiness omits execution isolation, two evidence indexes are absent in the PostgreSQL migration path, and deployment network restrictions still need verification.

[Deferred capability gates](DEFERRED_CAPABILITIES_REGISTER.md) retain future ownership where current boundaries support deferral. [Final test inventory](FINAL_TEST_INVENTORY.md) identifies 26 blocked cases.

## Phase 01.5 targeted remediation

FR-01 is safely disabled pending approval. FR-02 through FR-05 have targeted fixes with regression evidence. Prior findings and acceptance criteria remain in scope. Egress, complete isolation and real assessment integration require later-phase implementation. [Closure register](FR_BLOCKER_CLOSURE.md)

## Phase 01.6 targeted independent review

- **FR-01 / G01, G02, G07, G08.** Audit intake and worker refusal verified. Enabled DPDP data-flow and readiness routes bypass isolation for source analysis, and the missing-worktree path can substitute unrelated source. Open.
- **FR-02 / G18, G20, G21.** Unsupported applicability can satisfy mandatory CI evidence. Malformed SBOM input is recorded as completed by the worker. Open.
- **FR-03 / G20, G21.** Historical scanner-run responses remain unmarked and the progress view displays the legacy status as successful. Open.
- **FR-04 / G07.** Migration rollback and online workflow independently verified.
- **FR-05 / G01, G07.** Readiness contract and evidence index parity independently verified. Deployment isolation and egress remain unverified.

[Evidence and closure requirements](FR_INDEPENDENT_CLOSURE_REVIEW.md)

## Phase 01.7 implementation update

FR-01, FR-02 and FR-03 have targeted implementation evidence and require independent signoff. Persistent-only DPDP history, linked coverage and historical run classification address the Phase 01.6 findings. FR-04 and FR-05 retained existing corrections. [Invariant remediation](../phase-reports/PHASE_01_7_INVARIANT_REMEDIATION.md)

## Phase 01.8 final signoff findings

- **FR-02 / INV-02.** Cold CLI circular import prevents valid operational invocation. A supported nonempty dependency inventory fails ORM persistence, and contradictory exact lock evidence satisfies the in-process gate with directly seeded component rows.
- **FR-03 / INV-03.** An unlinked scanner row is eligible in the enabled API despite missing mandatory evidence. Historical CycloneDX export lacks classification and supplies an unknown revision as version 1.0.0. SPDX shares the version fallback in source.
- **FR-01, FR-04 and FR-05.** The disabled execution boundary, atomic migrations, index parity and separated readiness reproduced. Future deployment and complete runner verification remain deferred.

[Final invariant signoff](FINAL_INVARIANT_SIGNOFF.md) | [Reviewed baseline](REVIEWED_BASELINE_MANIFEST.md)

## Phase 01.9 implementation evidence

The five Phase 01.8 findings have targeted implementation changes and integration evidence. The baseline gate remains held pending independent verification. Verified isolated execution, live external scanner functionality, and unsupported dependency inventories remain outside the implemented scope. [Tests and limitations](PHASE_01_9_REGRESSION_RESULTS.md)

## Phase 01.13 remediation evidence

The Phase 01.12 INV-02 and FR-02 ambiguity finding has a strict decoding and evidence revision correction. The full-suite cross-session verification issue has pytest request-history isolation and retained production quota checks. Independent closure of those corrections and existing downstream obligations remain pending. [Regression results](PHASE_01_13_REGRESSION_RESULTS.md)

## Phase 01.15 implementation

The FR-03 CycloneDX scope discrepancy has an implemented persistence, evidence reconciliation and export correction. Independent confirmation of the new candidate remains pending. Unsupported installation, registry and dependency graph claims remain outside the baseline. [Field traceability](SBOM_FIELD_TRACEABILITY_MATRIX.md)
