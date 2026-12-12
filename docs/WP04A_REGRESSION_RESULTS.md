# WP-04A — Consolidated Regression Results

**Branch:** `wo/wp04-engineering-assurance`  
**Disposition:** **`WP04A_READY_FOR_INDEPENDENT_CLOSURE`**  
**Date:** 2026-12-12

## 1. Complete Safe Backend Regression Baseline

Command executed:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py "<scratch>\wp04a_baseline_clean.json" backend/tests -W default
```

Result:
- **Exit code:** `0`
- **Collected:** `1033` (`+5` new WP-04A tests over WP-04 baseline of `1028`)
- **Passed:** `1011` (`+5` over WP-04 baseline of `1006`)
- **Controlled Deferrals (Skipped):** `22` (all Class B/C deferrals preserved unchanged)
- **Failed:** `0`
- **Warnings:** `0`
- **Duration:** `804.16s` (`0:13:24`)

## 2. Focused Remediation, Contract, Security & Registry Suites (`-W error`)

| Suite | Result |
|---|---|
| `backend/tests/unit/test_wp04a_engineering_remediation.py` (all 19 regression cases + real `execute_scan_pipeline(worktree_dir=None)`) | **5 passed, 0 failed, 0 warnings** (`154.24s`, exit `0`) |
| `backend/tests/unit/test_wp04_engineering_assurance.py` | **5 passed, 0 failed, 0 warnings** (exit `0`) |
| `backend/tests/integration/test_phase026_openapi_contract.py` | **4 passed, 0 failed, 0 warnings** (exit `0`) |
| `backend/tests/security/test_route_inventory_default_deny.py` | **2 passed, 0 failed, 0 warnings** (exit `0`) |
| `backend/tests/unit/test_wp02_capability_registry.py` | **11 passed, 0 failed, 0 warnings** (exit `0`) |

## 3. Preserved WP-04R Reproductions & Live Offline Docker E02 Benchmark

- `wp04r_independent_verify.py` (exit `0`):
  - `py_defective`: `COMPLETED_WITH_FINDINGS`, `15` diagnostics (`ruff 0.17.6`, `python-3.11.9-ast`)
  - `py_clean`: `COMPLETED_CLEAN`, `0` diagnostics
  - `js_defective`: `COMPLETED_WITH_FINDINGS`, `2` diagnostics (`node v18.20.4`, `ts_config_quality 1.0.0`)
  - `js_clean`: `COMPLETED_CLEAN`, `0` diagnostics
  - BLOCKER-01 reproductions: Ruff exit 2 → `ERROR` (`exit=2`), Ruff timeout → `TIMEOUT`, Ruff malformed JSON → `ERROR`, Node timeout → `TIMEOUT`
  - BLOCKER-02 reproduction: mocked `firecracker --version` exit `0` → `probe_ok=False`, `UNAVAILABLE`, `IMPLEMENTED_RESTRICTED`
  - XML security: XXE blocked (`EntitiesForbidden`)

## 4. Frontend Tests, TypeScript Check & Production Build

Command executed in `frontend/`:
```powershell
npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build
```
- `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`
- `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`
- `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`
- `tsc --noEmit`: exit `0`
- `vite build`: `1684 modules transformed`, built in `37.47s` (exit `0`)
