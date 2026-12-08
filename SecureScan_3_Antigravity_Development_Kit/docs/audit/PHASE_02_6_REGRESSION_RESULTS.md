# PHASE 02.6 REGRESSION RESULTS

- **Date:** `2026-12-06`
- **Branch:** `feature/phase02-platform-foundation`
- **Parent Commit:** `8413241f3a7e0f589b2a04fa1589a6ccceff4831`
- **Candidate SHA-256:** `4a47288004a9260af0a11e94ac925e9799d8680532fadb0f8866b9136465c1e4`

## 1. Frontend Verification
- `npm.cmd run type-check` (`tsc --noEmit`): **PASS** (exit `0`)
- `npm.cmd run build` (`tsc && vite build`): **PASS** (exit `0`, `1649` modules transformed)
- `frontend/tests/phase015-render.tsx` (bundled via `esbuild` CJS + `node`): **PASS** (exit `0`)
- `frontend/tests/phase026-security.test.tsx` (bundled via `esbuild` CJS + `node`): **PASS** (exit `0`, `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`)

## 2. Backend Verification
- Targeted Phase 02.6 integration suite (`pytest backend/tests/integration/test_phase026_frontend_api_integration.py -v`): **2 passed** (`test_phase026_sessions_and_tenant_endpoints_fail_closed`, `test_phase026_health_capabilities_remain_unavailable`)
- Full safe backend suite (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/Scripts/python.exe backend/tests/run_baseline_review.py`):
  - **Collected:** `398`
  - **Passed:** `376` (`374` baseline + `2` new Phase 02.6 tests)
  - **Skipped (Controlled Deferrals):** `22` (unchanged)
  - **Failed:** `0`
  - **Warnings:** `30` (unchanged; zero new warnings suppressed or added)
  - **JSON Output:** `C:/Users/Vivan/.gemini/antigravity/brain/d9b3ce09-0e59-480f-b21a-9de30958d75b/scratch/phase02_6_baseline_review.json`

## 3. Environment & Hygiene Checks
- `.venv/Scripts/python.exe -m pip check`: **PASS** (`No broken requirements found.`)
- `alembic heads` (from `backend/`): `014_resource_tenant_isolation (head)` (**PASS**)
- `git diff --check`: **PASS** (exit `0`)
- Trailing whitespace check on `11` untracked files: `TRAILING_WS_BAD=[]` (**PASS**)
- `ast.parse` on `auth.py`, `authz.py`, `test_phase026_frontend_api_integration.py`: `AST_OK` (**PASS**)
