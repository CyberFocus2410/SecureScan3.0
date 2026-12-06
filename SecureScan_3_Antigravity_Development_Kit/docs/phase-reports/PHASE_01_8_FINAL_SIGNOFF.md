# Phase 01.8 final independent signoff

**Recommendation: BLOCKED**

5 December 2026. The reviewed baseline is the uncommitted remediation worktree `tmp/phase01-blocker-fixes`, branch `codex/phase01-blocker-fixes`, based on `a5b56e632c76540a379eca288a2211658e7553f3`. No application implementation, acceptance criteria or phase approval changed.

- **INV-01 supported for the current disabled boundary.** Submission, upload, direct worker use and stale RQ delivery refused unavailable execution. DPDP reads returned persisted evidence or explicit unavailability, with no source fallback. Real registered-worker readiness did not authorize assessment.
- **INV-02 open.** The actual CI executable fails on a circular import from a fresh Python process. The parser accepts a contradictory exact npm version as completed dependency coverage, and in-process CI accepts the resulting evidence when inventory rows are seeded. Independently, the persistence helper rejects valid nonempty inventory because it passes an unmapped field to the ORM. Six new negative reference checks passed.
- **INV-03 open.** Historical OSV labeling, fallback provenance and existing artifact byte preservation passed. The enabled scanner-runs API still labels an unlinked current-looking scanner row eligible even when the CI reconciliation rejects the audit. An enabled historical CycloneDX export lacks a provenance/coverage indication and fills an unknown project revision with `1.0.0`. Both CycloneDX and SPDX routes share the fallback by source review.
- **FR-04 and FR-05 preserved.** Disposable SQLite and PostgreSQL regression tests passed at revision `008_evidence_indexes`. Real PostgreSQL, Redis and RQ registration preserved control-plane readiness with assessment unavailable and submission refused. The stale application job was refused before source import.

The archived status-only positive probe is **classification A**. Its 11 passed and 1 failed result remains recorded. The tracked positive case keeps its success assertion, supplies linked synthetic evidence and passes in an initialized application process. The real CLI startup and real nonempty SBOM persistence failures are separate valid-path defects.

The original safe suite reproduced **238 collected, 216 passed, 22 blocked skips, zero failures**. The frozen suite includes six new negative reference tests and recorded **244 collected, 222 passed, 22 blocked skips, zero failures**. All 30 tracked invariant tests passed. Four separate independent assertions failed, and cold CLI startup returned exit 1. TypeScript, React server rendering, Vite, syntax, dependency and diff checks passed. Browser end-to-end, live OSV and production isolation remain unverified.

The handoff is prepared for review only. Close the enabled CLI, inventory and provenance defects, freeze and retest the corrected source, and obtain explicit human approval before starting Phase 02. No controlled-deferral amendment is recommended for adoption against this snapshot.

[Invariant evidence and commands](../audit/FINAL_INVARIANT_SIGNOFF.md) | [Reviewed manifest](../audit/REVIEWED_BASELINE_MANIFEST.md) | [Deferrals](../audit/FINAL_CONTROLLED_DEFERRALS.md) | [Handoff](../PHASE_02_HANDOFF.md)
