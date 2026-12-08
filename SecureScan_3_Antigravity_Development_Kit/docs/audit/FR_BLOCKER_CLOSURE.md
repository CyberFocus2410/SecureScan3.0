# FR blocker closure

The scope is the Phase 01.5 patch in the existing remediation worktree. The statuses here describe implementation evidence. Overall Phase 01 acceptance requires a targeted independent review and explicit human approval.

## FR-01 ? SAFELY_DISABLED_PENDING_APPROVAL

- **Original location and cause.** `api/v1/audits.py` dispatched before sandbox proof and used an in-process fallback. `workers/audit_worker.py` imported before worker-side enforcement. Sandbox launch selectors were accepted as proof.
- **Correction and files.** `core/assessment_execution.py`, audit and repository routes, worker entry, sandbox factory and hosted class, `render.yaml`, health and Home. Audit submission and upload close before side effects. Direct and queued entry refuse before source acquisition. Worker rechecks repository authorization separately.
- **Verification.** Instrumented API/worker tests forbid form parsing, queue transport, acquisition, language analysis and scanner adapters in development and production. Successful version probe and hosted selector fixtures leave policy closed. The real Redis/RQ smoke delivered the application entry point for a stale queued audit and verified the refusal event and untouched importer. RQ cancellation and failure paths also ran. React markup verifies the disabled action and explanation.
- **State and limits.** Static, dynamic and runtime database assessments are disabled. Existing authorized report and control-plane operations remain available. Phase 03 owns verified execution and network isolation. Phase 08 and 09 own dynamic and runtime database engine acceptance.

## FR-02 ? FIXED_AND_VERIFIED

- **Original location and cause.** `workers/audit_worker.py` omitted failed ToolRuns from aggregation. `cli/ci_gate.py` treated a low finding count as sufficient without mandatory audit evidence.
- **Correction and files.** Worker, `services/assessment_outcome.py`, normalization, scanner contracts/parsers, report collector and renderers, `cli/ci_gate.py`, comment generator and Audit Progress. Components persist terminal outcomes and reconcile once through the same coverage rules used by CI. Missing, conflicting or unverified rows do not establish coverage. Legacy evidence cannot satisfy the current pipeline revision. Valid findings can remain available even when coverage is incomplete.
- **Verification.** The actual worker orchestration regression uses mocked inert adapters to exercise raised exceptions, unavailable, timeout, malformed, missing, skipped and complete cases. It verifies ToolRuns, audit state, coverage and CI. CI also rejects historical results, while complete current fixture evidence within thresholds passes. Parser fixtures verify malformed or missing successful-output reports are downgraded to unverified.
- **State and limits.** Enabled for evaluating persisted evidence and blocked from untrusted workload execution. External scanner end-to-end and isolated worker execution are Phase 03/08 checks. Full release-gateway policy remains Phase 15.

## FR-03 ? FIXED_AND_VERIFIED

- **Original location and cause.** `scanners/osv.py` labeled internal fallback as completed external OSV. `api/v1/findings.py` substituted unsupported identity, version and confidence. Finding Detail lacked the historical warning.
- **Correction and files.** OSV scanner, result/run schemas and normalization, finding serializer/contract, migration 008, report collector/SARIF/Markdown/PDF/HTML, Finding Detail and the shared evidence notice. The internal adapter has its own run and finding identity. Execution provenance stores fallback, external state, known exit outcome and evidence validation state. Unknown historical fields remain null in the finding API and are explicitly unknown in SARIF. Original historical report bytes remain served through the prior artifact path.
- **Verification.** Synthetic missing, tampered receipt, exit failure, malformed JSON, timeout and valid-result cases ran. The tamper case uses the actual managed resolver on a fixture file without executing it. API detail, list, report collector and exports assert consistent unknown fields and historical labels. Existing artifact bytes and expiry checks ran. React render tests exercise the shared notice used by Finding Detail and summaries.
- **State and limits.** Historical reads and labeling are enabled. External OSV commands were mocked and no live OSV assessment was run. Managed engine verification and integration remain Phase 08.

## FR-04 ? FIXED_AND_VERIFIED

- **Original location and cause.** Alembic `env.py` relied on SQLite legacy driver transaction behavior. Revision 006 refused duplicate URL rollback after revision 007 could already remove an FK.
- **Correction and files.** `migrations/env.py` switches SQLite migration connections to explicit transaction control with `BEGIN IMMEDIATE` and transactional DDL for the online Alembic invocation. The existing revision 006 uniqueness check and historical revision IDs remain. Offline migration generation is deliberately rejected because it cannot apply the live data checks.
- **Verification.** `test_migrations.py` creates separate-session duplicate URLs, audit, grants and report metadata in disposable SQLite and PostgreSQL. Rejected downgrade from 008 to 005 preserved the revision, both records, grants, artifact reference, audit-target FK, indexes and schema. Supported downgrade to 007 and re-upgrade to 008 succeeded. SQLite historical upgrade/backfill and downgrade-to-base round-trip also ran.
- **State and limits.** Supported workflow is online Alembic on SQLite and PostgreSQL, with maintenance procedures appropriate to the deployment. An incompatible data state intentionally prevents restoring global URL uniqueness. No production migrations were run.

## FR-05 ? FIXED_AND_VERIFIED

- **Original location and cause.** `api/v1/health.py` only reported dependencies. The PostgreSQL migration path omitted two evidence lookup indexes.
- **Correction and files.** Health API separates liveness, control-plane readiness, execution readiness and per-capability status. Frontend uses the health contract. Migration 008 adds `ix_evidence_finding_id` and `ix_evidence_control_result_id`. Existing uniqueness constraints for control catalogue ID and DPDP audit ID are semantically equivalent to modeled uniqueness via indexes.
- **Verification.** Healthy control plane with unavailable isolation, missing DB, missing Redis, missing worker and refused submission for a healthy control plane all ran. Both indexes and rollback retention were checked on SQLite and PostgreSQL. React rendered unavailable capability with a disabled action. The build and Compose checks passed.
- **State and limits.** Control plane remains enabled. Assessment capability stays unavailable. Deployment-specific isolation and egress are unverified and assigned to Phase 03.

[Exact commands and per-case results](PHASE_01_5_TEST_INVENTORY.md) | [Execution boundary](ASSESSMENT_EXECUTION_BOUNDARY.md)

## Phase 01.6 independent disposition

The Phase 01.5 implementation claims above are retained as historical evidence. Independent review supersedes the disposition for FR-01, FR-02 and FR-03. FR-01 remains open through the DPDP control-plane source readers. FR-02 remains open for unsupported applicability and malformed SBOM coverage. FR-03 remains open for unmarked historical run provenance. FR-04 and FR-05 were verified on disposable infrastructure. [Independent closure review](FR_INDEPENDENT_CLOSURE_REVIEW.md)

## Phase 01.7 implementation closure

- FR-01. Persisted DPDP reads and direct source-service denial verified. Execution remains disabled pending approved Phase 03 isolation.
- FR-02. Mandatory component evidence and applicability are reconciled centrally. Unsupported waiver and malformed-lockfile regressions passed.
- FR-03. Historical scanner status retains explicit historical and assurance-ineligible classification. Scanner API and React regression passed.
- FR-04 and FR-05. Existing migration and readiness corrections passed unchanged regressions.

[Invariant definitions](ARCHITECTURAL_INVARIANTS.md) | [Regression results](PHASE_01_7_REGRESSION_RESULTS.md)

## Phase 01.8 independent signoff

- FR-01. The disabled boundary is supported for the reviewed routes, services and real stale queue delivery.
- FR-02. Remains open. Cold CI startup fails, supported nonempty SBOM persistence fails, and contradictory exact dependency versions can satisfy the in-process gate when evidence rows are present.
- FR-03. Remains open. Historical run handling improved; the current scanner API can still promote an unlinked run and historical SBOM export lacks a provenance marker.
- FR-04 and FR-05. Disposable rollback, migration/index parity and explicit unavailable assessment readiness were reproduced.

[Independent signoff and commands](FINAL_INVARIANT_SIGNOFF.md)

## Phase 01.9 targeted implementation

FR-02 and FR-03 have tested fixes for the five Phase 01.8 findings. FR-01 execution denial remains in force and FR-04/FR-05 remain separate mandatory regression gates. Independent closure and explicit human approval remain pending. [FIX-01 through FIX-05](PHASE_01_9_FIX_TRACEABILITY.md)

## Phase 01.10 independent closure

The baseline remains **BLOCKED**. FR-01's deny-before-acquisition boundary held in route, service and real stale-job tests. FR-02 remains open because the dependency identity defect bypassed mandatory evidence coverage and the standalone CI gate. FR-03 scanner links and historical exports passed, while the regenerated SBOM export inherited the incorrect upstream eligibility decision. FR-04 migration rollback and index parity and FR-05 readiness separation independently passed. The earlier implementation findings above remain part of the review record. [Closure evidence](PHASE_01_10_CLOSURE_EVIDENCE.md)

## Phase 01.12 independent closure

FR-01's execution denial boundary and the historical and scanner-specific provenance tests held. The dependency evidence aspect of FR-02 remains open because duplicate npm object members are silently collapsed before validation. FR-03's regenerated exports inherit that false coverage decision, while the historical artifact and scanner linkage cases passed. FR-04 migration atomicity and FR-05 readiness separation carried forward the prior independent infrastructure checks on unchanged implementation and configuration. The complete suite reproduced one authorization test obscured by rate limiting. [Independent evidence](PHASE_01_12_CLOSURE_EVIDENCE.md)

## Phase 01.13 implementation status

Strict decoding and persisted v2 evidence checks address the outstanding FR-02 dependency integrity finding. FR-03 regenerated exports and standalone CI inherit the shared decision. Historical artifacts and scanner linkage remain covered. The cross-session regression has deterministic limiter setup. FR-04 migration safety and FR-05 readiness separation were rerun with disposable infrastructure. Independent closure remains pending. [Implementation report](../phase-reports/PHASE_01_13_STRICT_INPUT_REMEDIATION.md)

## Phase 01.14 independent closure

The original Phase 01.12 strict-input and rate-limiter findings closed independently. FR-01's execution denial tests held. FR-02's tracked input, evidence and CI tests passed. FR-03 remains open for regenerated CycloneDX scope because a valid production dependency is emitted as optional with current assurance. FR-04 and FR-05 retain verified infrastructure evidence from unchanged paths. [Closure evidence](PHASE_01_14_CLOSURE_EVIDENCE.md)

## Phase 01.15 implementation

The Phase 01.14 FR-03 CycloneDX scope failure passed the unchanged probe after remediation. FR-02 reconciliation now checks persisted component identity, scope and depth against recorded evidence. FR-04 and FR-05 passed disposable database and worker verification. Independent closure remains pending. [Regression results](PHASE_01_15_REGRESSION_RESULTS.md)

## Phase 01.16 independent closure

The Phase 01.14 persistence loss closed on the unchanged probe. FR-02 remains open for the authoritative required-versus-optional root conflict, and FR-03 remains open because both regenerated SBOM exports present the conflicting scope as verified. FR-01's execution restrictions and historical access held. FR-04 passed fresh verification for migration 009. FR-05 readiness retained the existing conditional boundaries. [Closure evidence](PHASE_01_16_CLOSURE_EVIDENCE.md)

## Phase 01.17 implementation

FR-02 and FR-03 are remediated for authoritative npm root and lock-slot scope reconciliation (`npm-scope-reconciliation-v1`) in `sbom.py`, `evidence.py`, and `assessment_outcome.py`. All 11 Phase 01.16 supplemental cases, 168 targeted cases, both full safe backend suites, SQLite/PostgreSQL migrations, and Redis/RQ smoke checks passed. Independent closure and explicit human approval remain pending. [Phase 01.17 remediation report](../phase-reports/PHASE_01_17_CLAUDE_SEMANTIC_REMEDIATION.md)

## Phase 01.18 independent closure

The baseline remains **BLOCKED**. FR-01 execution denial, FR-04/FR-05 carried-forward infrastructure, and the Phase 01.16 required-versus-optional root conflict closure passed. However, FR-02 and FR-03 remain open because empty (`{}` or empty maps) and absent `package.json` inputs with nonempty `package-lock.json` root declarations bypass reconciliation and receive `COMPLETED` / `eligible_for_current_assurance = true` / CI exit `0`, and `.venv/Scripts/python.exe -m pip check` exits `1` due to `greenlet` missing from `backend/requirements.windows.lock`. [Phase 01.18 closure evidence](PHASE_01_18_CLOSURE_EVIDENCE.md) | [Environment verification](PHASE_01_18_ENVIRONMENT_VERIFICATION.md)

## Phase 01.19 implementation

FR-02 and FR-03 are remediated for manifest-presence and empty/absent manifest reconciliation (`npm-scope-reconciliation-v2`) in `sbom.py`, `evidence.py`, and `assessment_outcome.py`, and `greenlet==3.1.1` is pinned in `backend/requirements.windows.lock` (`pip check` exit `0`). All 180 targeted cases, both 360-case full safe backend suites (`338 passed, 22 skipped`), SQLite/PostgreSQL migrations (`4 passed`), PG writer (`1 passed`), Redis/RQ smoke (`exit 0`), and frontend checks passed. Independent closure and explicit human approval remain pending. [Phase 01.19 report](../phase-reports/PHASE_01_19_GEMINI_REMEDIATION.md)

## Phase 01.20 final independent closure

**`PASS_WITH_CONTROLLED_DEFERRALS_RECOMMENDED`** for candidate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`. FR-01 remains safely disabled pending Phase 03; FR-02 and FR-03 are independently verified closed across Cases A, B, and C, positive controls, `180` targeted cases, and both `360`-case full safe-suite runs (`338 passed, 22 skipped`); FR-04 and FR-05 retain carried-forward disposable infrastructure evidence; and `pip check` exits `0` (`greenlet==3.1.1`). Explicit human approval is required before Phase 02. [Phase 01.20 closure evidence](PHASE_01_20_CLOSURE_EVIDENCE.md)
