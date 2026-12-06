# Phase 01.19 Implementation Report: Manifest Reconciliation and Environment Repair

**Disposition:** `READY_FOR_INDEPENDENT_CLOSURE`  
**Worktree:** `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`, base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`)  
**Candidate Manifest:** 125 paths (`102 M`, `23 A (untracked)`), empty staging index, aggregate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`, Alembic head `009_sbom_component_scope`.

---

## 1. Blockers Resolved

1. **Manifest-Presence & Empty/Absent Manifest Reconciliation (`sbom.py`, `evidence.py`, `assessment_outcome.py`):**
   - Separated physical manifest presence (`has_manifest`) from nonempty declarations in `_reconcile_root_declarations` (`backend/app/services/sbom.py`). When `package.json` is present—even as `{}` or with empty dependency maps—its sections are reconciled against `package-lock.json` `packages[""]`; nonempty `lock_root` declarations or orphan `node_modules/` slots fail closed as `LOCKFILE_CONTRADICTORY`.
   - When `package.json` fails decoding/validation (`status == "FAILED"`), `inspect_dependency_inventory` clears all component `scope` fields to `None`.
   - When `package.json` is absent (lockfile-only), `package-lock.json` may still return informational components (`input_validation = "npm-input-validation-v2"`), but `scope_validation` is **not** emitted.
   - Tightened `_reconcile_root_slots` for `optionalDependencies`-only root packages with `dev: True`.
   - Upgraded `NPM_SCOPE_RECONCILIATION` to `"npm-scope-reconciliation-v2"` (`backend/app/core/evidence.py`) and updated `dependency_evidence_complete()` (`backend/app/services/assessment_outcome.py`) to require both `package.json` and `package-lock.json` with `npm-scope-reconciliation-v2` (or standalone `EMPTY_MANIFEST_VALID` `package.json`), rejecting prior `npm-scope-reconciliation-v1`, v2-only, and lockfile-only records.

2. **Python Environment Consistency (`backend/requirements.windows.lock`, `.venv`):**
   - Pinned `greenlet==3.1.1` in `backend/requirements.windows.lock` (`greenlet-3.1.1-cp311-cp311-win_amd64.whl`, SHA-256 `48ca08c771c268a768087b408658e216133aecd835c0ded47ce955381105ba39`) and installed it into `.venv` (`--only-binary=:all:`). `.venv/Scripts/python.exe -m pip check` now exits `0` (`No broken requirements found.`), with `145/145` locked packages matched.

3. **Tracked Regression Coverage (`test_sbom_semantic_roundtrip.py`, `test_phase019_closure.py`):**
   - Added `test_manifest_presence_decision_matrix` (10 parameterized end-to-end cases covering `{}` + empty lock, empty maps + empty lock, `{}` + nonempty lock, empty maps + nonempty lock, `{}` + empty lock + orphan slot, absent manifest + nonempty/empty lock, malformed manifest, invalid section type, and scoped/nested packages) and `test_prior_scope_reconciliation_revision_is_ineligible` (`npm-scope-reconciliation-v1` and missing `scope_validation`), and updated `test_phase019_closure.py:259` (`empty-manifest-with-lock` -> `NOT_VERIFIED`).

---

## 2. Verification Summary

- **Stage A + B Targeted Suite:** `180 passed, 5 warnings in 259.85s` (exit 0).
- **Stage C Infrastructure & Environment:** `pip check` exit 0, cold CLI `--help` exit 0, PostgreSQL 16 + SQLite migrations (`4 passed in 8.20s`), PG writer (`1 passed in 2.31s`), Redis/RQ smoke (`exit 0`).
- **Stage D Full Safe Suite:** Run A: `338 passed, 22 skipped, 5 warnings in 177.52s` (exit 0); Run B: `338 passed, 22 skipped, 5 warnings in 177.71s` (exit 0), identical per-case inventories and 22 preserved controlled deferrals.
- **Stage E Hygiene:** 210 Python files AST-checked (`0` errors), `git diff --check` exit 0, `tsc --noEmit` exit 0, React render exit 0, Vite production build (`1,641` modules in `8.63s`, exit 0).

Full details: [PHASE_01_19_REGRESSION_RESULTS.md](../audit/PHASE_01_19_REGRESSION_RESULTS.md) | [MANIFEST_PRESENCE_RECONCILIATION_CONTRACT.md](../audit/MANIFEST_PRESENCE_RECONCILIATION_CONTRACT.md) | [PHASE_01_19_ENVIRONMENT_REPAIR.md](../audit/PHASE_01_19_ENVIRONMENT_REPAIR.md).
