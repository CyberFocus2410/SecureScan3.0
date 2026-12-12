# WP-06 Regression Results

**Branch:** `wo/wp06-advanced-atlas-intelligence`  
**Base Accepted Checkpoint:** `33298643e74bc2e4b4a0196b2f98529f33eee3f3` (`WP05_ACCEPTED_RESTRICTED_AI_SWARM`, `1062 collected, 1040 passed, 22 deferred, 0 failed, 0 warnings`)  
**Schema Migration Head:** `019_swarm_execution_leases` (unchanged)

---

## 1. Complete Safe Backend Regression Baseline

Command:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"
.venv\Scripts\python.exe backend/tests/run_baseline_review.py "C:\Users\Vivan\.gemini\antigravity\brain\a82fa224-d2b8-427b-911e-d699fea4c208\scratch\wp06_baseline_final.json" backend/tests -W default
```

Result (`exit code 0`, duration `801.57s`):
- **Collected:** `1065` (+3 new WP-06 test functions in `backend/tests/unit/test_wp06_atlas_intelligence.py`)
- **Passed:** `1043`
- **Controlled deferrals (skipped):** `22` (15 Class B isolation-dependent + 7 Class C future runtime/API — preserved intact)
- **Unexpected failures:** `0`
- **Warnings:** `0`

---

## 2. Focused WP-06, Atlas, OpenAPI, and Default-Deny RBAC Suite (`-W error`)

Command:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"
.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp06_atlas_intelligence.py backend/tests/unit/test_atlas_intelligence.py backend/tests/integration/test_atlas_queries.py backend/tests/integration/test_phase026_openapi_contract.py backend/tests/security/test_route_inventory_default_deny.py -W error -v
```

Result (`exit code 0`, duration `44.63s`):
- **17 passed, 0 failed, 0 warnings**

---

## 3. Frontend Tests, TypeScript Check, and Production Build

Commands (in `frontend/`):
```powershell
npm.cmd test
npx.cmd tsc --noEmit
npm.cmd run build
```

Result (`exit code 0`):
- `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`
- `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`
- `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`
- `tsc && vite build`: `1684 modules transformed`, zero TypeScript errors, production bundle built cleanly.
