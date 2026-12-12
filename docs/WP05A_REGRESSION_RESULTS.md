# WP-05A Consolidated Regression Verification Results

**Work Package:** WP-05A (Consolidated AI Swarm Security, Governance & Verification Remediation)  
**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Reviewed WP-05 Candidate:** `90af27a8aa911aac065e593a077ad9c027899e23`  
**WP-05R Review Checkpoint:** `a72a3f961b6a5f01b510e070bb384c101c3e6c36`  
**Date:** 2026-12-12

---

## 1. Preserved WP-05R Independent Defect Reproductions
- **Command:** `.venv\Scripts\python.exe "C:\Users\Vivan\.gemini\antigravity\brain\a82fa224-d2b8-427b-911e-d699fea4c208\scratch\wp05r_independent_verify.py"`
- **Exit Code:** `0`
- **Results:**
  - `blocker01_a23_rubber_stamp`: `fabricated-compliance` -> `CONTRADICTED` (`det_ok: false`); `fabricated-runtime` -> `CONTRADICTED` (`det_ok: false`) — **CLOSED**
  - `blocker02_viewer_can_start_cancel`: `viewer_start_run_status: 403` — **CLOSED**
  - `blocker03_estimated_token_budget_bypass`: `max_input_tokens_cap: 500`, `estimated_calls_admitted_at_200_each: 2`, `total_tokens_estimated_accumulated: 600`, `budget_enforced: true` — **CLOSED**
  - `live_providers`: Local Ollama (`127.0.0.1:11434`) accurately reported as `CONFIGURATION_REQUIRED` (`available_models: []`, `inference_verified: false`); remote providers `CONFIGURATION_REQUIRED`.

## 2. Focused WP-05A Remediation Suite (`-W error`)
- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp05a_swarm_remediation.py -W error -v`
- **Exit Code:** `0`
- **Result:** **`11 passed in 53.49s`**, `0` failed, `0` warnings.

## 3. Focused Swarm + Contract + Default-Deny Security Suite (`-W error`)
- **Suites Verified:** `test_wp05_autonomous_swarm.py` (`12/12`), `test_wp05a_swarm_remediation.py` (`11/11`), `test_swarm_contracts.py` (`28/28`), `test_phase026_openapi_contract.py` (`4/4`), `test_route_inventory_default_deny.py` (`2/2`).
- **Result:** **`57/57` passed**, `0` failed, `0` warnings.

## 4. Complete Safe Backend Regression Baseline (Final Source)
- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py "...\wp05a_baseline_clean.json" backend/tests -W default`
- **Exit Code:** `0`
- **Result:** **`1056 collected, 1034 passed, 22 skipped (controlled deferrals), 0 failed, 0 warnings`** in `1211.16s` (`0:20:11`).
- **Delta vs WP-05 Baseline (`1045 collected, 1023 passed, 22 deferred`):** `+11` new WP-05A remediation tests, all `22` controlled Class B/C deferrals preserved unchanged, `0` regressions, `0` warnings.

## 5. Frontend Verification
- **Command:** `Set-Location frontend; npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build`
- **Exit Code:** `0`
- **Result:**
  - `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`
  - `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`
  - `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`
  - `tsc --noEmit`: `0` errors
  - `vite build`: succeeded (`1684 modules transformed`, `dist/assets/index-CecKxD48.js`)
