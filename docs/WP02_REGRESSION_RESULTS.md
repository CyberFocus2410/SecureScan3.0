# WP-02 Regression & Verification Results

**Branch:** `wo/wp02-capability-completeness`  
**Execution Date:** 2026-12-11  
**Baseline Delta:** `+11` new tracked WP-02 tests (`994` -> `1005` collected; `972` -> `983` passed; `22` controlled deferrals preserved; `0` failed; `0` warnings).

---

## 1. Executed Verification Commands & Outcomes

| Check | Command | Exit Code | Result |
|---|---|---:|---|
| **Full Safe Backend Baseline** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py <scratch>/wp02_baseline_clean.json backend/tests -W default` | `0` | **1005 collected, 983 passed, 22 skipped (Class B/C controlled deferrals), 0 failed, 0 warnings** (`523.91s`) |
| **WP-02 Unit & Tool Framework (`-W error`)** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp02_capability_registry.py backend/tests/unit/test_tool_framework.py -W error -v` | `0` | **16 passed, 0 failed, 0 warnings** (`31.72s`) |
| **Engine Registry & Security Gate (`-W error`)** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe -m pytest backend/tests/unit/test_api_db_assurance.py backend/tests/unit/test_cybersecurity_engines.py backend/tests/unit/test_wp02_capability_registry.py backend/tests/security/test_zero_active_engines_all_entrypoints.py -W error -q` | `0` | **160 passed, 0 failed, 0 warnings** (`59.75s`) |
| **Live Docker & Builtin Benchmark Matrix** | `.venv\Scripts\python.exe <scratch>/wp02_benchmark.py` (`EXECUTION_ENABLED=true`, `SCANNER_NETWORK_POLICY_MODE=deny`, `ExecutionContext` bound) | `0` | **7 tools benchmarked** (`5 TP, 2 FN, 0 FP, 7 TN`, 100% precision, 100% parser reliability, fail-closed verified for `codeql`, `dependency-check`, `joern`) |
| **Live Docker 11-Image Binary Probe** | `.venv\Scripts\python.exe <scratch>/wp02_probe_installed.py` | `0` | **11/11 local images present, 89/89 catalog binaries verified installed** |
| **OpenAPI TypeScript Contract Sync** | `.venv\Scripts\python.exe scripts/generate_openapi_types.py` + `test_phase026_openapi_contract.py` | `0` | `frontend/src/types/openapi.generated.ts` synced (`1003` lines); 4/4 contract tests passed |
| **Frontend Security Tests, Typecheck & Build** | `Set-Location frontend; npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build` | `0` | `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`; `tsc` clean; Vite built `1669` modules (`8.04s`) |

---

## 2. Preserved WP-01 Security & Baseline Invariants

- All **22 Class B/C controlled deferrals** preserved untouched.
- **0 warnings** across the full 1005-test suite.
- `test_wp01_production_execution.py` (`4/4`), `test_wp01a_lifecycle_and_recovery.py` (`5/5`), `test_wp01_lifecycle_and_hardening.py` (`11/11`), `test_wp01a_security_remediations.py` (`13/13`), `test_wp01b_egress_policy.py` (`8/8`), and `test_zero_active_engines_all_entrypoints.py` (`6/6`) all passed inside the final baseline run.
- `H-013` remains `CONFIGURATION_REQUIRED`.
