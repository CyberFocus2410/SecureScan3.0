# WP-06A Regression Results

**Branch:** `wo/wp06-advanced-atlas-intelligence`  
**Previous Independent Review Checkpoint:** `0304327d17ea84ea45d26fe89031359ef4db288c` (`WP06_BLOCKED`)  
**Alembic Head:** `019_swarm_execution_leases` (unchanged)

---

## 1. Complete Safe Backend Regression Baseline

Command:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"
.venv\Scripts\python.exe backend/tests/run_baseline_review.py "C:\Users\Vivan\.gemini\antigravity\brain\a82fa224-d2b8-427b-911e-d699fea4c208\scratch\wp06a_baseline_final.json" backend/tests -W default
```

Result (`exit code 0`, duration `814.35s`):
- **Collected:** `1069` (+4 new individually identifiable WP-06A remediation tests in `backend/tests/unit/test_wp06a_atlas_remediation.py`)
- **Passed:** `1047`
- **Controlled deferrals (skipped):** `22` (15 Class B + 7 Class C — preserved intact)
- **Unexpected failures:** `0`
- **Warnings:** `0`

---

## 2. Focused WP-06A, WP-06, Atlas, OpenAPI, Default-Deny RBAC, and WP-05B Suite (`-W error`)

Command:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"
.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp06a_atlas_remediation.py backend/tests/unit/test_wp06_atlas_intelligence.py backend/tests/unit/test_atlas_intelligence.py backend/tests/integration/test_atlas_queries.py backend/tests/integration/test_phase026_openapi_contract.py backend/tests/security/test_route_inventory_default_deny.py backend/tests/unit/test_wp05b_fencing_and_factual_verification.py -W error -v
```

Result (`exit code 0`, duration `70.05s`):
- **27 passed, 0 failed, 0 warnings**

---

## 3. Authenticated Playwright Chromium `/atlas` E2E (`Playwright 1.65.2`)

Command:
```powershell
$seed = .venv\Scripts\python.exe "...\scratch\wp06r_browser_seed.py"
$env:WP06R_SEED_JSON = $seed
node "...\scratch\wp06a_browser_verify.mjs"
```

Result (`exit code 0`, duration `36s`):
- `atlasGetStatus=200`, `alphaLoaded=true`, `betaLoaded=true`, `alphaLeakedToBeta=false`, `loggedOutToLogin=true`, `http500Count=0`, `pageErrors=[]`, `consoleErrors=[]`.

---

## 4. Frontend Tests, TypeScript Check, and Production Build

Commands (in `frontend/`):
```powershell
npm.cmd test
npx.cmd tsc --noEmit
npm.cmd run build
```

Result (`exit code 0`, duration `1m40s`):
- `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`
- `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`
- `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`
- `tsc && vite build`: `1684 modules transformed`, zero TypeScript errors.
