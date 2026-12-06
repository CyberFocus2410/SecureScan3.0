# Phase 01.9 implementation closure

**Implementation disposition: READY_FOR_FINAL_CLOSURE_REVIEW**

6 December 2026. The remediation worktree is `tmp/phase01-blocker-fixes` on `codex/phase01-blocker-fixes`, based on `a5b56e632c76540a379eca288a2211658e7553f3`. The overall Phase 01 gate remains **BLOCKED** pending independent closure verification and explicit human approval.

- **FIX-01.** Moved foundational enums and evidence classification to core. CLI startup and complete, incomplete and historical evaluations now run in fresh processes.
- **FIX-02.** Corrected the SBOM writer's mapped field and transaction rollback. Valid nonempty inventories persist through the real writer and the worker's synthetic orchestration.
- **FIX-03.** Validate exact npm versions and supported npm ranges against locked resolutions. Missing, contradictory, unsupported and malformed inputs cannot establish mandatory coverage.
- **FIX-04.** Coverage reconciliation is the authority for accepted scanner links. The scanner-runs and findings APIs, Audit Progress and regenerated reports/exports reflect that eligibility.
- **FIX-05.** CycloneDX and SPDX exports carry evidence and coverage context. An unknown audit revision is omitted from both source components. Original historical report bytes remain preserved.

All four unchanged signoff probes passed after reproducing their failures on the original code. Actual cold CLI startup changed from exit 1 to exit 0. Both final full-suite runs recorded 288 collected, 266 passed, 22 blocked and zero failures. Disposable database, stale RQ delivery and frontend checks are recorded separately. The archived Phase 01.6 status-only fixture retains its classification A and prior recorded failure.

Assessment execution remains disabled. Live external OSV, live scanner isolation, production egress and browser end-to-end operation remain unverified. The Phase 02 handoff and acceptance amendment remain held. No phase was started or branch integrated.

[Fix traceability](../audit/PHASE_01_9_FIX_TRACEABILITY.md) | [Regression results](../audit/PHASE_01_9_REGRESSION_RESULTS.md) | [Regenerated manifest](../audit/REVIEWED_BASELINE_MANIFEST.md)
