# WP-05B Consolidated Regression Verification Results

**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Previous WP-05A Candidate:** `c52f24aafc4f7c1d7ea54754d6131868ad5a5fad`  
**WP-05AR Independent Closure Checkpoint:** `089453672093f7d6bd69f11cb626a79393dae010`  
**Date:** 2026-12-12

---

## 1. Preserved WP-05AR Unresolved-Blocker Reproductions
- **Command:** `.venv\Scripts\python.exe "...\wp05ar_independent_closure.py"`
- **Exit Code:** `0`
- **Results:**
  - `task01_a23.paraphrased_on_completed_audit`:
    - `para-with-file-anchor`: `NOT_VERIFIED` (`det_ok: false`) — **CLOSED**
    - `typed-cat-fabricated-prose`: `NOT_VERIFIED` (`det_ok: false`) — **CLOSED**
    - `para-no-anchor`: `NOT_VERIFIED` (`det_ok: false`)
  - `task01_a23.orig_failed_audit`: `orig-comp`: `CONTRADICTED`, `orig-rt`: `CONTRADICTED`
  - `task02_authz`: `viewer: 403`, `auditor: 403`, `developer: 403`, `security_engineer: 200`, `org_owner: 200`, `cross_tenant: 404`, `revoked_session: 401`, `missing_csrf: 403`
  - `task03_pre_exec_rejection`: `rejected_before_provider: true`, `provider_http_calls: 0`
  - `task04_concurrent_cancel_overwrite`: `cancelled_mid_run: true`, `final_persisted_status: "cancelled"`, `cancelled_state_overwritten_by_completed: false` — **CLOSED**
  - `task06_streaming_and_gzip`: `chunked_aborted_early: true` (`33/100`), `gzip_error_class: "OVERSIZED_OUTPUT"`

## 2. Live Disposable PostgreSQL 16 Verification
- **Environment:** `postgres:16-alpine` (ephemeral container removed immediately after run)
- **Exit Code:** `0`
- **Result:** `{"pg16_migration_up_down_up": true, "pg16_concurrent_lease_winners": 1, "pg16_cancel_race_status": "cancelled", "pg16_lease_state": "revoked", "pg16_fenced": true}`

## 3. Focused WP-05B, WP-05A, WP-05 & Migration Verification (`-W error`)
- `test_wp05b_fencing_and_factual_verification.py`: `6/6` passed (`-W error`)
- `test_wp05a_swarm_remediation.py`: `11/11` passed (`-W error`)
- `test_wp05_autonomous_swarm.py`: `12/12` passed (`-W error`)
- `test_migrations.py`: `4/4` passed (`-W error`, verifying `019_swarm_execution_leases` up/down)
- Post-014 migration snapshot tests (`test_rbac_authorization.py`, `test_session_lifecycle.py`, `test_tenant_isolation.py`, `test_adversarial_foundation.py`): `4/4` passed (`-W error`)

## 4. Complete Safe Backend Regression Baseline (Final WP-05B Source)
- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py "...\wp05b_baseline_final.json" backend/tests -W default`
- **Exit Code:** `0`
- **Result:** **`1062 collected, 1040 passed, 22 skipped (controlled deferrals), 0 failed, 0 warnings`** in `633.92s` (`0:10:33`).
- **Delta vs WP-05A (`1056 collected, 1034 passed, 22 deferred`):** `+6` new WP-05B fencing & factual verification tests, all `22` controlled deferrals preserved unchanged, `0` regressions, `0` warnings.

## 5. Frontend Verification
- **Command:** `Set-Location frontend; npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build`
- **Exit Code:** `0`
- **Result:** `PHASE026`, `WP03`, `WP03A` passed; `tsc --noEmit` `0` errors; `vite build` succeeded (`1684 modules transformed`).
