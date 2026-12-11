# WP-04 — Operational & Fixture Benchmark Results

**Date:** 2026-12-11  
**Branch:** `wo/wp04-engineering-assurance`  
**Docker Sandbox Image:** `securescan-012b-static:local` (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--user=1000:1000`, `-v <repo>:/repo:ro`)

## 1. Live Offline Docker E02 Operational Benchmark (Real Container Execution)

Executed via `.venv\Scripts\python.exe wp04_live_e02_verify.py` with `EXECUTION_ENABLED=true`, `SANDBOX_IMAGE=securescan-012b-static:local`, and `use_docker=True`:

| Fixture | Language | Expected | Actual Outcome | Execution Environment | Diagnostics | Tools Executed | Rules Triggered | Duration |
|---|---|---|---|---|---:|---|---|---:|
| `py_defective` | Python | Findings | `COMPLETED_WITH_FINDINGS` | `wp01_offline_docker_sandbox` | 15 | `ruff`, `python_ast_quality` | `e02.ruff.F401`, `e02.ruff.F841`, `e02.ruff.E701`, `e02.python.high_complexity`, `e02.python.unreachable_code` | 2,469 ms |
| `py_clean` | Python | Clean | `COMPLETED_CLEAN` | `wp01_offline_docker_sandbox` | 0 | `ruff`, `python_ast_quality` | *(none)* | 1,984 ms |
| `js_defective` | JS / TS | Findings | `COMPLETED_WITH_FINDINGS` | `wp01_offline_docker_sandbox` | 2 | `node_syntax_check`, `ts_config_quality` | `e02.js.syntax_error`, `e02.ts.strict_disabled` | 1,797 ms |
| `js_clean` | JS (ESM) | Clean | `COMPLETED_CLEAN` | `wp01_offline_docker_sandbox` | 0 | `node_syntax_check` | *(none)* | 2,562 ms |

### Real Bug Caught & Fixed During Live Benchmark
- **First live run** revealed `ruff check --isolated` exited with code `2` because Ruff tried to create `/repo/.ruff_cache` on the read-only `/repo:ro` mount (`Read-only file system (os error 30)`).
- **Fix applied** in `backend/app/engineering/e02_runner.py`: added `--no-cache` to the Ruff command (`ruff check --isolated --no-cache --no-fix ...`).
- **Second live run** succeeded with `0` limitations and full `wp01_offline_docker_sandbox` Ruff + AST + `node --check` diagnostics (`4/4` fixtures exact match: `100%` precision, `100%` recall on synthetic E02 benchmark).

## 2. Full Pipeline Benchmark (Honest E02 Live + E03–E05 Fail-Closed)

Executed `run_engineering_pipeline(py_defective, intensity="DEEP", use_docker_e02=True)`:

| Engine | Outcome | Execution Environment | Security Pass Implied |
|---|---|---|---|
| **E02** | `COMPLETED_WITH_FINDINGS` | `wp01_offline_docker_sandbox` | `false` |
| **E03** | `ISOLATION_UNAVAILABLE` | `microvm_required` | `false` |
| **E04** | `ISOLATION_UNAVAILABLE` | `microvm_required` | `false` |
| **E05** | `NO_TESTS_DISCOVERED` | `static_discovery` | `false` |

## 3. Controlled Fixture Verification for E03–E05 Contracts (Unit Suite)

Verified in `backend/tests/unit/test_wp04_engineering_assurance.py` (`5 passed`, `-W error`):
- **E03 Build Failure Fixture:** Synthetic failing executor (`SyntaxError` / missing module) classified as `BUILD_FAILURE` (`customer_defect`) with secret redaction.
- **E03 Clean Build Fixture:** Synthetic passing executor -> `COMPLETED_CLEAN` (`security_pass_implied=False`).
- **E03 No microVM:** Without fixture executor and without microVM -> `ISOLATION_UNAVAILABLE` (`infrastructure_unavailable`).
- **E04 Runtime Crash & Secret Redaction Fixture:** Synthetic crash log containing `sk-live-secret1234567890abcdef` -> `RUNTIME_FAILURE`, raw secret stripped and replaced with `[REDACTED:...]`.
- **E05 Zero Tests Fixture:** Repository with no test files -> `NO_TESTS_DISCOVERED` (never `COMPLETED_CLEAN`).
- **E05 JUnit XML Failing Suite Fixture:** Parsed via `defusedxml` -> `TEST_FAILURE` (`passed=1, failed=1, total=2`).
- **E05 JUnit XML XXE / Malformed Fixture:** Rejected safely without external entity resolution.
