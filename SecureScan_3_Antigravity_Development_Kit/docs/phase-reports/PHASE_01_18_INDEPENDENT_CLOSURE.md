# Phase 01.18 Independent Dependency Semantics Verification and Baseline Closure

**Recommendation:** `BLOCKED`  
**Reviewed Candidate:** `tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`), base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`, 125 paths (`102 M`, `23 A (untracked)`), empty staging index, aggregate SHA-256 `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f`, Alembic head `009_sbom_component_scope`.

---

## 1. Executive Summary

Independent verification of the Phase 01.17 candidate confirms that:
1. The original Phase 01.16 required-versus-optional root conflict (`package.json` `dependencies` vs. `package-lock.json` `packages[""].optionalDependencies`) is **closed** across all 11 unchanged cases in `.venv/phase0116_independent.py` (11 passed, 0 failed, exit 0), as well as across the 168-case targeted regression suite and two identical 348-case full safe-suite runs (`326 passed, 22 skipped, 0 failed`).
2. However, independent semantic and environment verification identified **two blocking gaps** that prevent recommending `PASS_WITH_CONTROLLED_DEFERRALS_RECOMMENDED`:
   - **Blocker 1 — Empty and Absent Manifest Reconciliation Bypass (`INV-02`, `FR-02`, `FR-03`):** In `backend/app/services/sbom.py:135-151`, `_reconcile_root_declarations` uses `manifest_has_decls = has_manifest and any(manifest.get(sec) for sec in sections)`. When `package.json` is an explicitly empty object (`{}`) or declares empty dependency maps (`{"dependencies": {}, "devDependencies": {}, "optionalDependencies": {}}`) while `package-lock.json` `packages[""]` declares `{"dependencies": {"alpha": "1.0.0"}}`, reconciliation is bypassed (`source = lock_root`), `npm-scope-reconciliation-v1` is stamped on both files, `assess_coverage` returns `COMPLETED`, both CycloneDX 1.6 and SPDX 2.3 claim `eligible_for_current_assurance = "true"`, and cold `app.cli.ci_gate` exits `0`. Similarly, when `package.json` is absent (lockfile-only), `sbom.py:333` stamps `npm-scope-reconciliation-v1` and `assessment_outcome.py:38-61` treats the absent manifest as sufficient for full mandatory `sbom` assurance.
   - **Blocker 2 — Python Environment Dependency Inconsistency (`pip check`):** `.venv/Scripts/python.exe -m pip check` exits `1` with `sqlalchemy 2.0.36 requires greenlet, which is not installed.` The `.venv` environment matches `backend/requirements.windows.lock` 100% (all 144 pinned packages installed at exact versions, 0 missing, 0 mismatches), because `requirements.windows.lock` itself omits `greenlet` even though `SQLAlchemy==2.0.36` declares `Requires-Dist: greenlet !=0.4.17 ; python_version < "3.13" and (platform_machine == "AMD64" ...)`. No `greenlet` wheel exists in the local pip cache and no pinned `greenlet` version exists in `requirements.windows.lock` or `requirements.txt`.

No application source files or global Python packages were modified during this review. Phase 02 remains `NOT_STARTED`.

---

## 2. Candidate & Source Scope Verified

Comparing `PHASE_01_15_BASELINE_CANDIDATE_MANIFEST.md` (`c4d0d5b4abc976c568efc2648facf61f0b66bde255071e3aa31ebb279a0dfa56`) against `PHASE_01_17_BASELINE_CANDIDATE_MANIFEST.md` (`b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f`) confirmed that **only 6 files** changed across all 125 paths:
- `backend/app/core/evidence.py`
- `backend/app/services/assessment_outcome.py`
- `backend/app/services/sbom.py`
- `backend/tests/conftest.py`
- `backend/tests/integration/test_phase019_closure.py`
- `backend/tests/integration/test_sbom_semantic_roundtrip.py`

All migrations (`001`–`009`), ORM models, workers, API routes, CLI, infrastructure manifests, `requirements.windows.lock`, and frontend sources remain byte-for-byte unchanged from Phase 01.16.

---

## 3. Recommended Path Forward (Requires Human Decision)

Two options are available for human decision:
1. **Targeted Fix + Lock Repair:**
   - Update `_reconcile_root_declarations` in `backend/app/services/sbom.py` so `has_manifest=True` always reconciles `manifest` against `lock_root` (rejecting `{}` or empty dependency maps vs. nonempty `lock_root` as `LOCKFILE_CONTRADICTORY`), and ensure `has_manifest=False` (lockfile-only) does not stamp `npm-scope-reconciliation-v1` or satisfy mandatory `sbom` coverage.
   - Pin the exact appropriate `greenlet` version in `backend/requirements.windows.lock` (and `backend/requirements.txt` if appropriate) and install it into `.venv` from an approved wheel source so `pip check` exits `0`.
2. **Controlled-Restriction Alternative (for explicit human authorization):**
   - If authoritative npm scope reconciliation is instead deferred to Phases 04 and 08, implement and verify the controlled restriction documented in [BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md](../audit/BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md) (retaining historical SBOM reads and original artifact bytes while disabling current SBOM assurance across reconciliation, CycloneDX, SPDX, and standalone CI), together with resolving the `pip check` `greenlet` lock inconsistency.

Detailed technical evidence is recorded in [PHASE_01_18_CLOSURE_EVIDENCE.md](../audit/PHASE_01_18_CLOSURE_EVIDENCE.md) and [PHASE_01_18_ENVIRONMENT_VERIFICATION.md](../audit/PHASE_01_18_ENVIRONMENT_VERIFICATION.md).
