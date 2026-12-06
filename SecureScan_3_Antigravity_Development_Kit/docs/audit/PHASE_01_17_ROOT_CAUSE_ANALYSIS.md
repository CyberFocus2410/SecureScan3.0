# Phase 01.17 Root Cause Analysis

## 1. Original Defect
In Phase 01.16 (`PHASE_01_16_CLOSURE_EVIDENCE.md`), `.venv/phase0116_independent.py` demonstrated that when `package.json` declared `alpha@1.0.0` in `dependencies` (required production) and `package-lock.json` `packages[""]` declared `alpha@1.0.0` in `optionalDependencies`, SecureScan:
- Classified `alpha` as `optional` instead of rejecting the contradiction.
- Returned `inventory.status = "COMPLETED"` and stamped `npm-input-validation-v2` + `component_inventory_sha256`.
- Persisted `scope = "optional"`, passed `assess_coverage()`, passed `ci_gate` (exit 0), and exported `eligible_for_current_assurance = "true"` in CycloneDX and SPDX.

## 2. Architectural Root Cause
1. **Unreconciled Unioning (`backend/app/services/sbom.py:111-115, 171-175`):** `_required_names(manifest, packages[""])` unioned `dependencies` and `optionalDependencies` across both `package.json` and `packages[""]` before subtracting `optional`, and `root_optional` unioned `optionalDependencies` across both documents. This allowed `packages[""]` to silently override `package.json`'s required `dependencies` declaration into `optional` without checking whether the two root documents agreed.
2. **Missing Lock-Slot Flag Cross-Check:** `_npm_lock_inventory` did not verify whether `node_modules/<pkg>` flags (`dev`, `optional`, `devOptional`) contradicted the declared manifest section (e.g., `dependencies`-only package marked `optional: True` or `dev: True` in its lock slot, or `devDependencies`-only package missing `dev: True`).
3. **Unchecked `peerDependencies`:** `_dependency_requirements` included `peerDependencies` without peer/meta scope semantics, defaulting peer packages to `prod`.
4. **Evidence Revision Coupling:** `npm-input-validation-v2` could be attached to pre-Phase 01.17 records that suffered from this scope-downgrade defect, requiring a distinct scope-reconciliation eligibility marker (`npm-scope-reconciliation-v1`) so legacy v2 records cannot satisfy current mandatory coverage.

## 3. Resolution Summary
- Replaced union-based root resolution in `backend/app/services/sbom.py` with `_reconcile_root_declarations`, `_reconcile_root_slots`, and `_clear_scopes`.
- Added `NPM_SCOPE_RECONCILIATION = "npm-scope-reconciliation-v1"` in `backend/app/core/evidence.py` and enforced it in `backend/app/services/assessment_outcome.py:dependency_evidence_complete`.
- Preserved `NPM_INPUT_VALIDATION = "npm-input-validation-v2"` and lockfile-only / empty-manifest compatibility for unchanged Phase 01.7/01.8/01.9/01.14 probes.
