# WP-04AR — Independent Execution & Regression Verification Record

**Candidate:** `2d8585c59f4f18ead0c2e4f053aae4277616ca96`  
**Disposition:** **`WP04_ACCEPTED_RESTRICTED_ENGINEERING_ASSURANCE`**  
**Date:** 2026-12-12

## 1. Commands Executed & Exit Codes

| # | Command | Result | Exit Code |
|---|---|---|---:|
| 1 | `git rev-parse --abbrev-ref HEAD; git log -n 4 --format="%H %s"; git status -s` | Branch `wo/wp04-engineering-assurance`, exact 4-commit ancestry, clean tree | `0` |
| 2 | `.venv\Scripts\python.exe "<scratch>\wp04ar_closure_verify.py"` | `18/18` manifest hashes matched; BLOCKER-01 & BLOCKER-02 closed; Docker labels & JUnit bounds verified; `4/4` live E02 fixtures matched (`15`, `0`, `2`, `0`) | `0` |
| 3 | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp04a_engineering_remediation.py backend/tests/unit/test_wp04_engineering_assurance.py backend/tests/integration/test_phase026_openapi_contract.py backend/tests/security/test_route_inventory_default_deny.py backend/tests/unit/test_wp01b_egress_policy.py backend/tests/unit/test_wp02_capability_registry.py backend/tests/unit/test_wp03_workspace_and_evidence.py backend/tests/unit/test_wp03a_bootstrap_authz_and_concurrency.py -W error -q` | **`45 passed in 177.01s (0:02:57)`**, `0` failed, `0` warnings | `0` |

## 2. Original 4 Live Offline Docker E02 Fixtures (Task 06)

Executed inside `securescan-012b-static:local` (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--user=1000:1000`, `-v <repo>:/repo:ro`):

| Fixture | Outcome | Diagnostics | Observed Tool Attribution |
|---|---|---:|---|
| `py_defective` | `COMPLETED_WITH_FINDINGS` | **15** | `python_ast_quality:python-3.11.9-ast`, `ruff` (qualified `"unknown"` when parallel version probe timed out under CPU load; `0.17.6` confirmed in isolated probe) |
| `py_clean` | `COMPLETED_CLEAN` | **0** | Clean; `0` false positives |
| `js_defective` | `COMPLETED_WITH_FINDINGS` | **2** | `node_syntax_check:v18.20.4`, `ts_config_quality:1.0.0` |
| `js_clean` | `COMPLETED_CLEAN` | **0** | Clean; `0` false positives |

## 3. Verification of 19 Regression Cases Across 5 WP-04A Tests (Task 07)

Confirmed by inspection and live `-W error` execution of `backend/tests/unit/test_wp04a_engineering_remediation.py`:
- `test_e02_failure_semantics_ruff_and_node_never_masked`: exercises cases **1, 2, 3, 4, 5, 6, 7, 16**.
- `test_dedicated_app_runtime_admission_rejects_version_only_probes`: exercises cases **8, 9, 10, 17**.
- `test_execution_context_propagation_into_docker_sandbox`: exercises cases **12, 13**.
- `test_junit_xml_bounds_and_validation`: exercises case **18** (below, at, and above byte limit + root validation + testcase budget).
- `test_audit_worker_pipeline_worktree_none_stale_lease_exception_and_distinct_metrics`: exercises cases **11, 14, 15, 19** (real `execute_scan_pipeline(worktree_dir=None)`, authoritative Docker labels, `FindingModel`/`EvidenceModel`/`ScannerRunModel`/`AtlasNode`/`AtlasEdge`, controlled exception handling, stale-lease fencing, and distinct E02/E06 API metrics).

## 4. Reused Complete Baseline (Unmodified Candidate Source)

- Backend complete safe baseline (`run_baseline_review.py`, candidate `2d8585c59f4f18ead0c2e4f053aae4277616ca96`): `1033 collected, 1011 passed, 22 controlled deferrals, 0 failed, 0 warnings` (`exit 0`).
- Frontend (`npm test`, `tsc --noEmit`, `vite build`): all passed (`exit 0`).
