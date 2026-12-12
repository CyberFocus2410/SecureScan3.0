# WP-04R — Independent Engineering Verification Record

**Candidate:** `f97369f8eb7b4428eaa8f7055267d7abcf18c945`  
**Disposition:** `WP04_BLOCKED`

## 1. Live E02 Fixture Verification (Task 01 & Task 09)

Command executed:
```powershell
.venv\Scripts\python.exe "<scratch>\wp04r_independent_verify.py"
```

| Fixture | Outcome | Environment | Count | Verified Diagnostic Details |
|---|---|---|---:|---|
| `py_defective` | `COMPLETED_WITH_FINDINGS` | `wp01_offline_docker_sandbox` | 15 | `app.py:4` `e02.python.high_complexity`, `app.py:17` `e02.python.unreachable_code`, `app.py:1` `e02.ruff.F401`, `app.py:2` `e02.ruff.F401`, `app.py:6..15` `e02.ruff.E701`, `app.py:17` `e02.ruff.F841` |
| `py_clean` | `COMPLETED_CLEAN` | `wp01_offline_docker_sandbox` | 0 | Clean; 0 false positives |
| `js_defective` | `COMPLETED_WITH_FINDINGS` | `wp01_offline_docker_sandbox` | 2 | `tsconfig.json:1` `e02.ts.strict_disabled` (`ts_config_quality`), `broken.js:1` `e02.js.syntax_error` (`node_syntax_check`) |
| `js_clean` | `COMPLETED_CLEAN` | `wp01_offline_docker_sandbox` | 0 | Clean; 0 false positives |

### Defects Found in E02 & Language Matrix
1. **BLOCKER-01:** Simulated Ruff crash (`exit_code=2`), Ruff timeout, Ruff malformed JSON, and `node --check` timeout ALL returned `COMPLETED_CLEAN` (`exit_code=0`).
2. **MAJOR-01:** `LANGUAGE_SUPPORT_MATRIX` claims `"eslint (--no-eslintrc)"` / `"eslint"` for JS/TS while `e02_runner.py` executes `node --check` + `tsconfig.json` only (`e02_runner_executes_eslint: false`). Ruff and Node diagnostics record `tool_version="isolated-docker"` instead of actual versions.

## 2. E03–E05 Contract & XML Security Verification (Tasks 04, 05, 06)

- **E03 Build Intelligence:** Static manifest validation, `DependencyCachePolicy` SHA-256 verification, and deterministic `BUILD_FAILED` classification pass unit tests; `BUILD_SUCCEEDED` cannot be produced without an executor.
- **E04 Runtime Intelligence:** Bounded crash/health contract and `redact_text()` secret stripping verified; remains `IMPLEMENTED_RESTRICTED`.
- **E05 Functional Testing:**
  - Zero tests -> `NO_TESTS_DISCOVERED` (never `Pass`).
  - `parse_junit_xml_results()` blocked XXE payload (`EntitiesForbidden` via `defusedxml`) and accurately parsed `total=5, passed=2, failed=1, errors=1, skipped=1`.
  - **MAJOR-02:** Missing max-size guard on `xml_text` before `DefusedET.fromstring()`.

## 3. Audit Pipeline Persistence Verification (Task 07)

- Standalone `persist_engineering_evidence_and_atlas()` passed unit tests (`lease_valid=False` raises `LEASE_FENCING_VIOLATION`; `lease_valid=True` persists `FindingModel`, `EvidenceModel`, `AtlasNode`, `AtlasEdge`).
- **BLOCKER-03:** Actual `audit_worker.py:593` checks `if worktree_dir` instead of `if not is_web_only and target_dir`, causing real `execute_scan_pipeline(audit_id)` runs (`worktree_dir=None`) to skip WP-04 completely; line 614 hardcodes `lease_valid=True`; line 621 calls undefined `logger.warning(...)`.

## 4. Task 10 Targeted Regression Suite

Command executed:
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp04_engineering_assurance.py backend/tests/integration/test_phase026_openapi_contract.py backend/tests/security/test_route_inventory_default_deny.py backend/tests/unit/test_wp01b_egress_policy.py backend/tests/unit/test_wp02_capability_registry.py backend/tests/unit/test_wp03_workspace_and_evidence.py backend/tests/unit/test_wp03a_bootstrap_authz_and_concurrency.py -W error -q
```
- **Result:** `40 passed in 62.21s`, exit code `0`, `0` warnings.
