# WP-04 — Regression & Verification Results

**Branch:** `wo/wp04-engineering-assurance`  
**Accepted Base:** `4a8640f4e69d1117e4c9080fce82e359b1767e7b` (`WP03_ACCEPTED_FUNCTIONAL_FRONTEND`)  
**Date:** 2026-12-11

## 1. Complete Safe Backend Regression Baseline

Command executed:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py "<scratch>\wp04_baseline_clean.json" backend/tests -W default
```

Result:
- **Exit code:** `0`
- **Collected:** `1028` (`+5` new WP-04 tests over WP-03A baseline of `1023`)
- **Passed:** `1006` (`+5` over WP-03A baseline of `1001`)
- **Controlled Deferrals (Skipped):** `22` (exact Class B/C deferrals preserved unchanged)
- **Failed:** `0`
- **Warnings:** `0`
- **Duration:** `584.33s` (`0:09:44`)

## 2. Focused WP-04, Contract, Security & Registry Suites (`-W error`)

| Suite | Command / Target | Result |
|---|---|---|
| WP-04 Engineering Assurance | `pytest backend/tests/unit/test_wp04_engineering_assurance.py -W error -v` | **5 passed, 0 failed, 0 warnings** (exit `0`) |
| OpenAPI Contract Sync | `pytest backend/tests/integration/test_phase026_openapi_contract.py -W error -v` | **4 passed, 0 failed, 0 warnings** (exit `0`) |
| Route Inventory Default-Deny & CSRF | `pytest backend/tests/security/test_route_inventory_default_deny.py -W error -v` | **2 passed, 0 failed, 0 warnings** (exit `0`) |
| WP-02 Capability & 24-Engine Registry | `pytest backend/tests/unit/test_wp02_capability_registry.py -W error -v` | **11 passed, 0 failed, 0 warnings** (exit `0`) |

## 3. Live Offline Docker E02 Operational Benchmark

Command executed:
```powershell
.venv\Scripts\python.exe "<scratch>\wp04_live_e02_verify.py"
```
- `py_defective`: `COMPLETED_WITH_FINDINGS` (`wp01_offline_docker_sandbox`, `15` diagnostics from `ruff` + `python_ast_quality`, `2,469 ms`)
- `py_clean`: `COMPLETED_CLEAN` (`wp01_offline_docker_sandbox`, `0` diagnostics, `1,984 ms`)
- `js_defective`: `COMPLETED_WITH_FINDINGS` (`wp01_offline_docker_sandbox`, `2` diagnostics from `node_syntax_check` + `ts_config_quality`, `1,797 ms`)
- `js_clean`: `COMPLETED_CLEAN` (`wp01_offline_docker_sandbox`, `0` diagnostics, `2,562 ms`)
- `full_pipeline_py_bad`: `E02=COMPLETED_WITH_FINDINGS`, `E03=ISOLATION_UNAVAILABLE`, `E04=ISOLATION_UNAVAILABLE`, `E05=NO_TESTS_DISCOVERED`, `security_pass_implied=false`

## 4. Frontend Tests, Typecheck & Production Build

Command executed in `frontend/`:
```powershell
npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build
```
- `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`
- `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`
- `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`
- `tsc --noEmit`: exit `0`
- `vite build`: `1684 modules transformed`, built in `19.48s` (exit `0`)

## 5. Live HTTP Default-Deny Probe

- `GET http://127.0.0.1:8800/api/v1/platform/workspace/engineering?organization_id=x&project_id=y` (unauthenticated) -> `HTTP 401`
