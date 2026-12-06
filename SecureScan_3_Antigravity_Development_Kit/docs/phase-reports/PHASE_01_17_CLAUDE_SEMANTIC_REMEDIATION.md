# Phase 01.17 Claude Semantic Remediation Report

**Disposition:** **READY_FOR_INDEPENDENT_CLOSURE**  
**Worktree:** `tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`, base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`)  
**Migration Head:** `009_sbom_component_scope`  
**Candidate Manifest SHA-256:** `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f` (125 paths)

---

## 1. Summary of Remediation
- Reproduced the Phase 01.16 failure on `.venv/phase0116_independent.py` (10 passed, 1 failed on conflicting `dependencies` vs `optionalDependencies` root declarations).
- Replaced the union-based root resolution in `backend/app/services/sbom.py` with authoritative root declaration reconciliation (`_reconcile_root_declarations`), lock-slot flag reconciliation (`_reconcile_root_slots`), and fail-closed scope clearing (`_clear_scopes`).
- Introduced `NPM_SCOPE_RECONCILIATION = "npm-scope-reconciliation-v1"` in `backend/app/core/evidence.py` and enforced it alongside `NPM_INPUT_VALIDATION = "npm-input-validation-v2"` in `backend/app/services/assessment_outcome.py`, ensuring prior v2-only records cannot satisfy current mandatory coverage while remaining readable.
- Added a 15-case parameterized scope reconciliation matrix and a legacy v2 marker rejection test in `backend/tests/integration/test_sbom_semantic_roundtrip.py`.

## 2. Changed Files in Worktree
1. `backend/app/core/evidence.py` — Added `NPM_SCOPE_RECONCILIATION = "npm-scope-reconciliation-v1"`.
2. `backend/app/services/sbom.py` — Added `_reconcile_root_declarations`, `_reconcile_root_slots`, `_clear_scopes`, `peerDependencies`/`peerDependenciesMeta` fail-closed handling, and `scope_validation` stamping.
3. `backend/app/services/assessment_outcome.py` — Enforced `scope_validation == NPM_SCOPE_RECONCILIATION` in `dependency_evidence_complete`.
4. `backend/tests/conftest.py` — Added `scope_validation` to `complete_component_evidence` fixture.
5. `backend/tests/integration/test_phase019_closure.py` — Aligned two non-empty lockfile fixtures with matching `package.json` declarations.
6. `backend/tests/integration/test_sbom_semantic_roundtrip.py` — Added `test_dependency_scope_reconciliation_matrix` (15 cases) and `test_legacy_v2_validation_marker_cannot_satisfy_current_coverage`.

## 3. Links
- [Root Cause Analysis](../audit/PHASE_01_17_ROOT_CAUSE_ANALYSIS.md)
- [Dependency Scope Reconciliation Contract](../audit/DEPENDENCY_SCOPE_RECONCILIATION_CONTRACT.md)
- [Regression Results](../audit/PHASE_01_17_REGRESSION_RESULTS.md)
- [Candidate Manifest](../audit/PHASE_01_17_BASELINE_CANDIDATE_MANIFEST.md)
