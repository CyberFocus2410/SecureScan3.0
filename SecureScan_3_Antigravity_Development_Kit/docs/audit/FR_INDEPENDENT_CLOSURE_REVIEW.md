# FR independent closure review

## FR-01 - OPEN

- **Source reviewed.** `backend/app/core/assessment_execution.py:8`, `api/v1/audits.py:88`, `api/v1/repositories.py:82`, `workers/audit_worker.py:143,416`, sandbox factory and hosted class, Render, scheduler and CLI, `api/v1/dpdp.py:123-142,162-199`.
- **Confirmed.** Central assessment policy remains unavailable regardless of settings, worker registration or executable probe. Audit intake, archive parsing at upload, worker dispatch and stale/duplicate deliveries were checked. Current worker rejected a real stale RQ job before calling the instrumented importer. Existing grant and cancellation tests passed. Scheduled comparison reads existing audits. CI evaluates persisted evidence. The factory excludes hosted and development fallbacks.
- **Remaining blocker.** The owner-scoped DPDP data-flows GET always calls source extraction. A leftover worktree is inspected and the absent-worktree branch falls back to a bundled fixture or the service working directory. The DPDP readiness GET hands an existing worktree to the readiness engine without the capability check. Three inert probes got HTTP 200 and observed the source call; the call was stubbed in each case. Existing authorized historical reporting should use persisted evidence only, returning explicit unavailability where source would be required. No repository transport, untrusted parser input or live assessment was invoked by these probes.

## FR-02 - OPEN

- **Source reviewed.** `backend/app/workers/audit_worker.py:245-305,323-383`, `services/assessment_outcome.py:18-41`, `services/sbom.py:15-113`, `cli/ci_gate.py`, audit/API/report coverage fields, security/DPDP control evaluation and Audit Progress.
- **Confirmed.** Existing actual orchestration tests use inert mocked adapters for exceptions, unavailable, timed-out, malformed, missing, skipped and complete states. The independent CLI accepted supported complete fixture evidence and refused missing, conflicting and historical evidence. The independent CI probe calls the command entry point and checks its return code.
- **Remaining blocker.** Reconciliation accepts a truthy `applicability_checked` marker as sufficient for any mandatory component, with no component-specific applicability policy. A synthetic SBOM waiver produced a zero-finding pass and exit 0. This demonstrates a validation gap in persisted evidence; it does not establish that external callers can write ToolRun records. Further, the SBOM parser swallows errors and its worker caller records a completed component even when a malformed lockfile yields no inventory. The independent worker probe confirmed that false completed state using the real SBOM parser with inert scanner substitutions. Coverage consumers inherit the resulting overstatement. Require policy-backed applicability, represent parse failures and absent evidence explicitly, and repeat worker and CI checks.

## FR-03 - OPEN

- **Source reviewed.** `backend/app/scanners/osv.py:61-112`, `services/normalization.py:35-60,125-195`, `api/v1/findings.py:26-114`, `schemas/scanner_run.py`, `reporting/collector.py:39-49,280-299`, SARIF/Markdown and Finding Detail/Audit Progress.
- **Confirmed.** Mocked OSV execution distinguished missing/tampered, external failure, malformed output and internal fallback. Finding detail/list and export checks preserved unknown scanner, version and confidence. Historical report bytes remained unchanged. Existing React regression rendered the historical notice.
- **Remaining blocker.** The enabled scanner-runs API returns persisted historical run rows without the audit evidence classification. A seeded historical `osv-scanner / 1.9.2 / COMPLETED` response returned exactly that identity, version and outcome with null provenance and no historical or unverified marker. Audit Progress paints the raw result as successful. The report collector includes a global historical marker but still copies the raw scanner metadata. Distinguish reported historical claims from verified scanner execution consistently across API and UI. Preserve immutable artifacts. Live external OSV remains unverified.

## FR-04 - VERIFIED

- **Source reviewed.** Alembic `backend/migrations/env.py:23-57` and revisions 005 through 008. SQLite takes the write reservation with `BEGIN IMMEDIATE` before mutation and Alembic uses transactional DDL. A busy writer can cause the online command to fail before changes. The online duplicate-URL check remains in 006; SQLite serialization and PostgreSQL constraint/transaction behavior protect the rollback. Offline SQL is refused at environment entry.
- **Actual evidence.** The migration suite passed on independently started PostgreSQL 16.15 and disposable SQLite. The incompatible downgrade preserved both repository records, their grants, artifact metadata, audit-target FK, schema and indexes at revision 008. The compatible 008-to-007 downgrade and re-upgrade passed. The SQLite historical migration round-trip and offline refusal passed. No production database or deployment lock contention was exercised.

## FR-05 - VERIFIED

- **Source reviewed.** `backend/app/api/v1/health.py:16-69`, `core/assessment_execution.py`, migration 008, evidence ORM definitions and `frontend/src/pages/Home/HomePage.tsx:49-56,679-683`.
- **Actual evidence.** Real PostgreSQL 16.15 and Redis 7.4.1 plus worker registration returned 200 with control plane ready and static capability unavailable. Submission returned 503. Removing worker registration or pointing to unavailable Redis returned dependency failure. Liveness remained 200. The database failure fixture returned 503. Both evidence indexes exist on SQLite and PostgreSQL. The existing control catalogue and DPDP audit uniqueness constraints provide the modeled uniqueness semantics even where index representation differs. TypeScript, production build and React rendering passed.
- **Limit.** This verifies health semantics and denial at audit submission. FR-01 remains open for other enabled endpoints. No browser, assessment runner or deployment egress verification was performed.

[Final test results](PHASE_01_FINAL_TEST_RESULTS.md) | [Phase recommendation](../phase-reports/PHASE_01_6_TARGETED_ACCEPTANCE.md)
