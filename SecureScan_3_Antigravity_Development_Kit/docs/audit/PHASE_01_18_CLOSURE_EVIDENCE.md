# Phase 01.18 Independent Closure Evidence

## 1. Candidate Snapshot Verification

- **Worktree:** `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`, base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`)
- **Inventory:** 125 paths (`102 M`, `23 A (untracked)`), empty Git staging index (`git diff --cached --name-only` empty).
- **Aggregate SHA-256:** `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f` (independently recomputed and matched byte-for-byte against `PHASE_01_17_BASELINE_CANDIDATE_MANIFEST.md`).
- **Main checkout:** `git status --short` showed no tracked application modifications (`?? SecureScan_3_Antigravity_Development_Kit/`, `?? Upgrade/`).
- **Probe hashes preserved:**
  - `.venv/phase0116_independent.py`: `731ac7eedf3b28afb60aa2573cdc3b9e05eda4e2abe81ce6039823fceaac3ea5`
  - `.venv/phase0114_independent.py`: `2a13ad59e63f6593c14a5f405d72d81e837aacf08d458a521bc7db69220f0f83`

---

## 2. Executed Verification Results

All Python runs used `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes/.venv/Scripts/python.exe` with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `PYTHONDONTWRITEBYTECODE=1`, and `SECURESCAN_PHASE019_SCHEMA_DIR=.venv`.

| Check | Command / Scope | Observed Result |
|---|---|---|
| Phase 01.16 independent probe | `run_baseline_review.py .venv/phase0118_probe.json ... .venv/phase0116_independent.py` | **11 passed, 5 warnings in 29.90s** (exit 0) |
| Targeted regression suite | `phase0116_independent.py`, `phase0114_independent.py`, `phase0112_duplicate_identity.py`, `phase0110_dependency_identity.py`, `phase018_signoff_probes.py`, `test_sbom_semantic_roundtrip.py`, `test_phase019_closure.py`, `test_phase017_invariants.py`, `test_phase018_evidence_references.py`, `test_targets_api.py`, `test_rate_limiting_enforcement_returns_429` | **168 passed, 5 warnings in 179.99s** (exit 0) |
| Full safe suite — Run A | `run_baseline_review.py .venv/phase0118_full_a.json ... backend/tests` | **348 collected: 326 passed, 22 skipped, 5 warnings in 192.77s** (exit 0) |
| Full safe suite — Run B | `run_baseline_review.py .venv/phase0118_full_b.json ... backend/tests` | **348 collected: 326 passed, 22 skipped, 5 warnings in 171.06s** (exit 0) |
| Run A vs. Run B comparison | JSON inventory diff | **Identical (`a == b` is `True`)**: 326 passed; 22 blocked (`15` classification B Phase 03 static sandbox/tools + `7` classification C future runtime/API engines) |
| `pip check` | `.venv/Scripts/python.exe -m pip check` | **Exit 1:** `sqlalchemy 2.0.36 requires greenlet, which is not installed.` |

### Carried-Forward Infrastructure Evidence (Unchanged Files)
Comparing manifests confirmed that migrations `001`–`009`, `backend/app/models/models.py`, `backend/app/workers/audit_worker.py`, `backend/app/api/v1/health.py`, `compose.yaml`, `infrastructure/*`, and `frontend/*` are **byte-for-byte unchanged** since Phase 01.16/01.17. Therefore, Phase 01.16/01.17 disposable PostgreSQL 16 (`test_migrations.py` 4 passed; `test_nonempty_writer_transaction_and_ownership` 1 passed), Redis/RQ (`phase015_rq_smoke.py` exit 0), TypeScript, React render, and Vite build (`1,641 modules`) evidence carries forward.

---

## 3. Semantic Review Findings (`sbom.py` & `assessment_outcome.py`)

### 3.1 Verified Working Semantics
- **Root declaration conflicts (`_reconcile_root_declarations`):** When `package.json` declares any dependency (`dependencies`, `devDependencies`, `optionalDependencies`), `packages[""]` in `package-lock.json` must match across all three sections; missing entries return `LOCKFILE_INCOMPLETE`, and moved sections (e.g., `dependencies` vs. `optionalDependencies` or `devDependencies`) or extra root declarations return `LOCKFILE_CONTRADICTORY`.
- **Unsupported `peerDependencies` / `peerDependenciesMeta`:** Fail closed as `UNSUPPORTED_REQUIREMENT` (`NOT_VERIFIED`).
- **Overlapping `dependencies` + `devDependencies`:** Resolves to `prod` and tolerates `dev: true` on the lock slot (documented in `DEPENDENCY_SCOPE_RECONCILIATION_CONTRACT.md` §2.3 to accommodate npm v7/v8 lockfile emission when a package appears in both sections), while rejecting `optional: true` or `devOptional: true`.
- **Overlapping `dependencies` + `optionalDependencies`:** Follows npm precedence (`optional`), provided both `package.json` and `packages[""]` agree and version specs match.
- **Failed reconciliation scope clearing (`_clear_scopes`):** Sets all component `scope` fields to `None` (`unknown` in exports) and omits `component_inventory_sha256`, `input_validation`, and `scope_validation`.
- **Legacy v2-only invalidation:** `dependency_evidence_complete()` enforces both `input_validation == "npm-input-validation-v2"` and `scope_validation == "npm-scope-reconciliation-v1"`, rejecting legacy v2-only npm records while keeping historical reads and exports functional.

### 3.2 Demonstrated Blocker: Empty and Absent Manifest Bypass
- **Exact source locations:**
  - `backend/app/services/sbom.py:135-151` (`_reconcile_root_declarations`)
  - `backend/app/services/sbom.py:331-333` (`inspect_dependency_inventory`)
  - `backend/app/services/assessment_outcome.py:38-61` (`dependency_evidence_complete`)
- **Minimal reproduction (synthetic probe):**
  1. `package.json = {}` (or `{"dependencies": {}, "devDependencies": {}, "optionalDependencies": {}}`) with `package-lock.json` `packages[""] = {"dependencies": {"alpha": "1.0.0"}}` and `"node_modules/alpha": {"version": "1.0.0"}`.
  2. Absent `package.json` (lockfile-only) with the same `package-lock.json`.
- **Actual observed output (through real `inspect_dependency_inventory`, `persist_sbom_components`, `assess_coverage`, `TestClient` CycloneDX/SPDX, and fresh-process `app.cli.ci_gate`):**
  - `empty_obj_manifest_with_nonempty_lock: inv=COMPLETED persisted=1 cov=COMPLETED ci_exit=0 cdx_eligible=true spdx_eligible=true`
  - `empty_maps_manifest_with_nonempty_lock: inv=COMPLETED persisted=1 cov=COMPLETED ci_exit=0 cdx_eligible=true spdx_eligible=true`
  - `absent_manifest_lock_only: inv=COMPLETED persisted=1 cov=COMPLETED ci_exit=0 cdx_eligible=true spdx_eligible=true`
  - *(Control `nonempty_manifest_with_empty_lock_root` properly returned `status=NOT_VERIFIED`, `dep_complete=False`, `kind=LOCKFILE_INCOMPLETE`, `scopes=[('alpha', None)]`.)*
- **Violated invariant & affected enabled paths:** Violates `INV-02` (and `FR-02`/`FR-03`) across `inspect_dependency_inventory`, `assess_coverage`, `/api/v1/audits/{id}/sbom/cyclonedx`, `/api/v1/audits/{id}/sbom/spdx`, and `app.cli.ci_gate`.
- **Minor secondary observation:** In `_reconcile_root_slots` (`sbom.py:168`), a root `optionalDependencies`-only package (not in `devDependencies`) with `"dev": True, "optional": True` (or `"devOptional": True`) in its lock slot is accepted as `"optional"` because `is_dev_flag and not is_opt_flag` is `False`.
