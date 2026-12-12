# WP-02A Regression & Verification Results

- **Branch:** `wo/wp02-capability-completeness`
- **Execution Date:** 2026-12-11
- **Baseline Delta:** `+8` new tracked WP-02A tests (`1005` -> `1013` collected; `983` -> `991` passed; `22` controlled deferrals preserved; `0` failed; `0` warnings).

---

## 1. Executed Verification Commands & Outcomes

| Check | Command | Exit Code | Result |
|---|---|---:|---|
| **Full Safe Backend Baseline** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py <scratch>/wp02a_baseline_clean.json backend/tests -W default` | `0` | **1013 collected, 991 passed, 22 skipped (Class B/C controlled deferrals), 0 failed, 0 warnings** (`306.59s`) |
| **WP-02A + WP-02 + Extended Tools (`-W error`)** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe -m pytest backend/tests/unit/test_extended_tools.py backend/tests/unit/test_wp02_capability_registry.py backend/tests/unit/test_wp02a_integrity_remediation.py -W error -q` | `0` | **22 passed, 0 failed, 0 warnings** (`14.95s`) |
| **Live Docker Benchmark Re-Verification + Talisman + DB Persistence** | `.venv\Scripts\python.exe <scratch>/wp02a_benchmark.py` (`EXECUTION_ENABLED=true`, `SCANNER_NETWORK_POLICY_MODE=deny`, `ExecutionContext` bound) | `0` | **Original 14 cases:** `7 TP, 0 FN, 0 FP, 7 TN` (`100%` precision/recall/accuracy/F1); **Talisman:** `2` findings on `.git` RSA key, `0` on clean repo; **Live DB persistence:** `14` findings, `14` evidence rows, `8` runs, `100%` digest/native_severity/revision |
| **`securescan-sast-heavy:local` Rebuild (`libmagic1`)** | `docker build` (`libmagic1` added to `infrastructure/docker/sidecar-sast-heavy.Dockerfile` and applied to `securescan-sast-heavy:local`) | `0` | ScanCode 33.0.0 runs cleanly offline (`Errors count: 0`, `2` AGPL findings detected) |
| **Frontend Security Tests, Typecheck & Build** | `Set-Location frontend; npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build` | `0` | `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`; `tsc` clean; Vite built `1669` modules (`9.00s`) |
| **OpenAPI Contract & Migrations** | Verified inside full 1013-test baseline (`test_phase026_openapi_contract.py` `4/4`, `test_migrations.py` `4/4`, WP-01/01A/01B regressions `41/41`) | `0` | All passed, `0` warnings |
