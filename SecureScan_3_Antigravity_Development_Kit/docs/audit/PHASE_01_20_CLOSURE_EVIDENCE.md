# Phase 01.20 Independent Closure Evidence

## 1. Candidate & Changed-File Verification

- **Worktree:** `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes` (`codex/phase01-blocker-fixes`, base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`)
- **Inventory:** `125` paths (`102 M`, `23 A (untracked)`), empty staging index, aggregate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` (recomputed independently and matched against `PHASE_01_19_BASELINE_CANDIDATE_MANIFEST.md`).
- **Changed files relative to Phase 01.17/01.18 (`b8e559d1...`):**
  1. `backend/app/core/evidence.py`
  2. `backend/app/services/assessment_outcome.py`
  3. `backend/app/services/sbom.py`
  4. `backend/requirements.windows.lock`
  5. `backend/tests/integration/test_phase019_closure.py`
  6. `backend/tests/integration/test_sbom_semantic_roundtrip.py`
- **Preserved original probe SHA-256 hashes:**
  - `.venv/phase0116_independent.py`: `731ac7eedf3b28afb60aa2573cdc3b9e05eda4e2abe81ce6039823fceaac3ea5`
  - `.venv/phase0114_independent.py`: `2a13ad59e63f6593c14a5f405d72d81e837aacf08d458a521bc7db69220f0f83`
  - `.venv/phase0112_duplicate_identity.py`: `5067c96bb4d06a6d53d0222c378525937ce6af4aea8a8515d6bf4efda7c49e10`
  - `.venv/phase0110_dependency_identity.py`: `fafbb8c0fd27ac48520e4fc7f4f375d68a8dacce50fe9ee3a38e4de554744073`
  - `.venv/phase018_signoff_probes.py`: `5db637f108420ed0cc27e481399752e27b65e7f20a646f646ec361ef1e895050`

---

## 2. Independent Phase 01.18 Blocker & Positive-Control Probe Results

Executed directly against `inspect_dependency_inventory`, `persist_sbom_components`, `assess_coverage`, `TestClient` CycloneDX 1.6 / SPDX 2.3 endpoints (validated against local official schemas), and fresh-process `app.cli.ci_gate`:

| Case | Inventory | Persisted | Coverage | CI Exit | CDX / SPDX Eligible | `scope_validation` |
|---|---|---|---|---|---|---|
| `CASE_A_empty_obj_nonempty_lock` | `NOT_VERIFIED` | `1` | `NOT_VERIFIED` | `1` | `false` / `false` | `None` / `None` |
| `CASE_B_empty_maps_nonempty_lock` | `NOT_VERIFIED` | `1` | `NOT_VERIFIED` | `1` | `false` / `false` | `None` / `None` |
| `CASE_C_absent_manifest_lock_only` | `COMPLETED` | `1` | `NOT_VERIFIED` | `1` | `false` / `false` | `None` |
| `POS_empty_manifest_no_lock` | `COMPLETED` | `0` | `COMPLETED` | `0` | `true` / `true` | `npm-scope-reconciliation-v2` |
| `POS_empty_manifest_empty_lock` | `COMPLETED` | `0` | `COMPLETED` | `0` | `true` / `true` | `npm-scope-reconciliation-v2` |
| `POS_nonempty_matching_prod_dev_opt` | `COMPLETED` | `3` | `COMPLETED` | `0` | `true` / `true` | `npm-scope-reconciliation-v2` |

`test_phase019_closure.py:259` (`empty-manifest-with-lock`) was reviewed and confirmed to test `STRICT_MANIFEST` replaced with `{}` against nonempty `STRICT_LOCK`; updating its expectation from `COMPLETED` to `NOT_VERIFIED` reflects the actual contradictory fixture.

---

## 3. Executed Test Suites & Hygiene Results

| Check | Result |
|---|---|
| Targeted probes & regressions (`phase0120_targeted.json`) | **180 passed, 5 warnings in 217.94s** (exit 0) |
| Full safe suite — Run A (`phase0120_full_a.json`) | **360 collected: 338 passed, 22 skipped, 5 warnings in 210.39s** (exit 0) |
| Full safe suite — Run B (`phase0120_full_b.json`) | **360 collected: 338 passed, 22 skipped, 5 warnings in 164.54s** (exit 0) |
| Run A vs. Run B comparison | **Identical (`a == b` is `True`)**: 338 passed; 22 blocked (`15` classification B Phase 03 static sandbox/tools + `7` classification C future runtime/API engines) |
| Archived Phase 01.6 classification A reference | Retained: **12 collected, 11 passed, 1 failed** (status-only ToolRun refusal) |
| Cold CLI (`python -m app.cli.ci_gate --help`) | **Exit 0** |
| `pip check` | **Exit 0** (`No broken requirements found.`) |
| Git diff whitespace (`git diff --check`) | **Exit 0** |
| Python AST syntax (210 `.py` files, tracked + untracked) | **0 errors** |
| Frontend (`tsc --noEmit`, `esbuild`+`node` React render, `vite build --configLoader runner`) | **Exit 0** (`TS_EXIT:0`, `RENDER_EXIT:0`, `VITE_EXIT:0` — 1,641 modules in 5.14s) |

### Carried-Forward Infrastructure Evidence (Unchanged Files)
Migrations `001`–`009`, `models.py`, `audit_worker.py`, `health.py`, `compose.yaml`, and `infrastructure/*` are byte-for-byte unchanged since Phase 01.19/01.16. Phase 01.19 disposable PostgreSQL 16 (`test_migrations.py` 4 passed; `test_nonempty_writer_transaction_and_ownership` 1 passed) and Redis/RQ (`phase015_rq_smoke.py` exit 0) evidence carries forward cleanly.
