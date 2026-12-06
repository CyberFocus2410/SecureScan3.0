# Phase 01.7 invariant remediation

**Implementation disposition: READY_FOR_FINAL_INDEPENDENT_SIGNOFF**

The overall Phase 01 gate remains **BLOCKED** pending independent signoff and explicit human approval. Work remains uncommitted in `tmp/phase01-blocker-fixes` on `codex/phase01-blocker-fixes`, based on `a5b56e632c76540a379eca288a2211658e7553f3`. The acceptance amendment remains an unapproved draft. Phase 02 and Phase 03 remain unstarted.

- **INV-01.** DPDP history reads persisted data and returns explicit unavailability when evidence is absent. Direct source-analysis services check capability before I/O. Upload, dispatch and RQ refusal remain in force.
- **INV-02.** Mandatory coverage requires linked execution evidence and component-specific applicability. SBOM distinguishes valid empty input, incomplete coverage and parser failure. CI fails closed even if the finding count is zero.
- **INV-03.** Historical scanner status is preserved with explicit assurance ineligibility. API, regenerated reports and Audit Progress distinguish recorded status from verified execution. Original historical artifact bytes remain unchanged.

All six previously failing assertions passed. The tracked invariant module passed 30 tests. Two full baseline runs each collected 238, passed 216 and recorded 22 blocked cases with zero failures. SQLite and PostgreSQL migration checks and the real Redis/RQ stale-job regression passed. Python syntax, dependency consistency, Git whitespace, TypeScript, React rendering and production build checks passed.

The unchanged archived probe script finished with one failure after remediation. Its old success fixture only records completion flags, which the new policy rejects. The tracked successor preserves the assertion and supplies linked synthetic evidence. Runtime isolation, live OSV, full browser workflows, deployment egress and unsupported dependency formats outside the documented inventory scope remain unverified.

[Architectural invariants](../audit/ARCHITECTURAL_INVARIANTS.md) | [Regression results and commands](../audit/PHASE_01_7_REGRESSION_RESULTS.md)
