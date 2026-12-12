# WP-05 — Consolidated Regression Results

**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Disposition:** **`WP05_IMPLEMENTED_READY_FOR_REVIEW`**  
**Date:** 2026-12-12

## 1. Complete Safe Backend Regression Baseline

Command executed:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py "<scratch>\wp05_baseline_clean.json" backend/tests -W default
```

Result:
- **Exit code:** `0`
- **Collected:** `1045` (`+12` new WP-05 tests over WP-04A baseline of `1033`)
- **Passed:** `1023` (`+12` over WP-04A baseline of `1011`)
- **Controlled Deferrals (Skipped):** `22` (all Class B/C deferrals preserved unchanged)
- **Failed:** `0`
- **Warnings:** `0`
- **Duration:** `531.30s` (`0:08:51`)

## 2. Focused WP-05, Swarm, OpenAPI & Security Suites (`-W error`)

| Suite | Result |
|---|---|
| `backend/tests/unit/test_wp05_autonomous_swarm.py` (12 individually identifiable tests covering all Task 24 items + 16 benchmark scenarios + HTTP OpenAI-compatible end-to-end) | **12 passed, 0 failed, 0 warnings** (exit `0`) |
| `backend/tests/unit/test_swarm_contracts.py` (24-agent Pydantic contracts & DAG) | **28 passed, 0 failed, 0 warnings** (exit `0`) |
| `backend/tests/integration/test_phase026_openapi_contract.py` | **4 passed, 0 failed, 0 warnings** (exit `0`) |
| `backend/tests/security/test_route_inventory_default_deny.py` | **2 passed, 0 failed, 0 warnings** (exit `0`) |
| `backend/tests/unit/test_wp03_workspace_and_evidence.py` + `test_wp05_autonomous_swarm.py` | **14 passed, 0 failed, 0 warnings** (`21.85s`, exit `0`) |

## 3. Frontend Tests, TypeScript Check & Production Build

Command executed in `frontend/`:
```powershell
npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build
```
- `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`
- `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`
- `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`
- `tsc --noEmit`: exit `0`
- `vite build`: `1684 modules transformed`, built in `21.23s` (exit `0`)

## 4. Live Local Provider Probe

- `list_provider_readiness(probe_local=True)` (exit `0`):
  - `ollama`: `CONFIGURATION_REQUIRED` (`configured=true, reachable=true, inference_verified=false, available_models=[]`)
  - `openai_compatible`, `gemini`, `anthropic`, `openrouter`: `CONFIGURATION_REQUIRED`
  - `mock`: `FIXTURE_VERIFIED` (explicit-only)
