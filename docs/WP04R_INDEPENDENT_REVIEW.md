# WP-04R — Consolidated Independent Engineering Assurance Review

**Disposition:** **`WP04_BLOCKED`**  
**Branch:** `wo/wp04-engineering-assurance`  
**Reviewed Candidate:** `f97369f8eb7b4428eaa8f7055267d7abcf18c945`  
**Accepted WP-03 Parent:** `4a8640f4e69d1117e4c9080fce82e359b1767e7b`  
**Application Source Modified During Review:** **None (`0` source files edited)**  
**Review Date:** 2026-12-12

## 1. Executive Verdict

Independent review of candidate `f97369f8eb7b4428eaa8f7055267d7abcf18c945` verified:
- **Candidate Integrity (Task 00):** Exact branch, ancestry, clean tree, and **27/27** SHA-256 hashes in `docs/WP04_CANDIDATE_MANIFEST.md` match with `0` mismatches.
- **Zero Regression on WP-01–WP-03 (Task 10):** `40 passed, 0 failed, 0 warnings` (`-W error`, exit `0`) across WP-04, OpenAPI, route-inventory, WP-01B, WP-02, WP-03, and WP-03A suites; existing `1028 collected / 1006 passed / 22 deferred / 0 failed / 0 warnings` baseline remains valid for unmodified source.
- **Live E02 Fixture Execution (Tasks 01, 09):** All 4 original fixtures (`py_defective`: 15 diagnostics, `py_clean`: 0, `js_defective`: 2, `js_clean`: 0) executed inside real WP-01 `DockerSandbox` (`securescan-012b-static:local`, `--network=none`).

However, adversarial inspection and concrete runtime reproductions demonstrated **3 Blockers and 2 Majors** that violate mandatory WP-04 security, honesty, and pipeline integration requirements. WP-04 is therefore **`WP04_BLOCKED`** (WP-05 is **not** marked ready).

---

## 2. Demonstrated Findings

### BLOCKER-01 — E02 Tool Failures & Timeouts Silently Masked as `COMPLETED_CLEAN`
- **Locations:**
  - `backend/app/engineering/e02_runner.py:293-301` (`_run_ruff_in_docker`)
  - `backend/app/engineering/e02_runner.py:362-380` (`_run_node_syntax_in_docker`)
  - `backend/app/engineering/e02_runner.py:428-466` (`run_e02_code_quality`)
- **Defect:** When `ruff` crashes (`exit_code=2`), times out (`timeout`), or emits malformed JSON (`malformed`), or when `node --check` times out, `run_e02_code_quality()` ignores the failure status and sets `outcome = EngineeringOutcome.COMPLETED_CLEAN` with `resources.exit_code = 0` whenever `all_diags` is empty. Additionally, a Docker runtime failure (`exit_code=-1`, non-timeout) in `_run_node_syntax_in_docker` is misclassified as a customer `e02.js.syntax_error` instead of an infrastructure error.
- **Concrete Reproduction (`wp04r_independent_verify.py`):**
  - `ruff_exit2_outcome`: `"COMPLETED_CLEAN"` (`exit_code: 0`)
  - `ruff_timeout_outcome`: `"COMPLETED_CLEAN"`
  - `ruff_malformed_outcome`: `"COMPLETED_CLEAN"`
  - `node_timeout_outcome`: `"COMPLETED_CLEAN"`
- **Required Correction:** Track per-tool terminal failure states (`timeout`, `error`, `malformed`, `unavailable`); never return `COMPLETED_CLEAN` when an expected isolated tool crashed, timed out, or produced unparseable output — emit `EngineeringOutcome.TIMEOUT` or `EngineeringOutcome.ERROR` (`customer_defect_vs_infra="infrastructure_restriction"`) and propagate the actual non-zero `exit_code`.

---

### BLOCKER-02 — Version-Only Dedicated Application Runtime Probe (`probe_dedicated_app_runtime`)
- **Locations:**
  - `backend/app/execution/app_isolation.py:76-114` (`probe_dedicated_app_runtime`)
  - `backend/app/execution/app_isolation.py:148-181` (`engineering_capabilities`)
- **Defect:** `probe_dedicated_app_runtime()` verifies readiness solely by checking `shutil.which(binary)` and `[binary, "--version"]` exiting `0`. Binary installation alone cannot prove KVM/microVM availability, kernel/rootfs readiness, or functional isolation — and `orchestrator.py` does not yet contain a live Firecracker/gVisor/Kata executor implementation (`isolated_executor is None` falls through to a stub error).
- **Concrete Reproduction (`wp04r_repro_b2_b3.py`):**
  - Setting `APP_EXECUTION_ENABLED=true`, `APP_EXECUTION_RUNTIME=firecracker` with a mocked `firecracker --version` exit `0` returned:
    - `probe_ok: true`
    - `probe_runtime: "firecracker"`
    - `app_build_status: "AVAILABLE"`, `app_build_disposition: "OPERATIONAL_VERIFIED"`
    - `app_runtime_status: "AVAILABLE"`, `app_functional_test_status: "AVAILABLE"`
- **Required Correction:** Replace the version-only check with a fail-closed functional microVM isolation readiness gate (requiring both verified microVM runtime prerequisites + a bounded functional isolation smoke test AND an actual wired microVM executor implementation). Until a real microVM executor and functional probe exist, `probe_dedicated_app_runtime()` MUST remain fail-closed (`False`, `"unverified"`).

---

### BLOCKER-03 — `audit_worker.py` Pipeline Bypass (`worktree_dir` vs `target_dir`), Unfenced Lease, Undefined `logger`, and Dropped `ExecutionContext`
- **Locations:**
  - `backend/app/workers/audit_worker.py:593-622`
  - `backend/app/engineering/e02_runner.py:288-295, 365-372`
- **Defect:**
  1. `audit_worker.py:593` gates WP-04 on `if worktree_dir and Path(worktree_dir).is_dir():` instead of `if not is_web_only and target_dir and Path(target_dir).is_dir():`. In every real API/RQ git-clone or ZIP-upload audit, `worktree_dir` is `None` (`target_dir` holds the cloned/staged worktree at line 369), so **WP-04 never executes at all in real assessments**.
  2. `audit_worker.py:614` hardcodes `lease_valid=True` without calling `_assert_valid_lease_fence(db, audit_id, lease_mgr, sched_job, lease)` before persisting engineering findings/Atlas nodes/coverage.
  3. `audit_worker.py:621` calls `logger.warning(...)`, but `logger` is never defined in `audit_worker.py` (which uses `logging.getLogger("securescan.worker")`), causing `NameError` if an engineering exception occurs.
  4. `e02_runner.py:288,365` hardcodes `"worker_id": "e02-worker"`, `"attempt": 1` and omits `"lease_id"` instead of accepting and forwarding authoritative `ExecutionContext` (`job_id`, `worker_id`, `lease_id`, `attempt`) from `audit_worker.py`.
- **Concrete Reproduction (`wp04r_repro_b2_b3.py`):**
  - `audit_worker_uses_worktree_dir_instead_of_target_dir: true`
  - `audit_worker_hardcodes_lease_valid_true: true`
  - `audit_worker_calls_undefined_logger_warning: true`
  - `e02_runner_hardcodes_worker_id: true`
  - `e02_runner_omits_lease_id: true`
- **Required Correction:** Run WP-04 against `target_dir` (when `not is_web_only and target_dir and target_dir.is_dir()`), pass authoritative `ExecutionContext` (`worker_id`, `lease_id`, `attempt`) into `run_engineering_pipeline` -> `run_e02_code_quality` -> `DockerSandbox.execute`, enforce `_assert_valid_lease_fence(...)` before `persist_engineering_evidence_and_atlas()`, replace `logger.warning` with `logging.getLogger("securescan.worker").warning(...)`, and add an end-to-end `execute_scan_pipeline(worktree_dir=None)` persistence test verifying `FindingModel`, `EvidenceModel`, `AtlasNode`, `AtlasEdge`, and `audit.coverage_json["engineering"]`.

---

### MAJOR-01 — Unexecuted ESLint Claim in Language Matrix & Hardcoded `"isolated-docker"` Tool Version
- **Locations:**
  - `backend/app/engineering/discovery.py:310, 322` (`LANGUAGE_SUPPORT_MATRIX`)
  - `backend/app/execution/app_isolation.py:143`
  - `backend/app/engineering/e02_runner.py:322, 368`
- **Defect:** `LANGUAGE_SUPPORT_MATRIX` and `engineering_capabilities()` advertise `"eslint (--no-eslintrc)"` / `"eslint"` for JavaScript and TypeScript even though `e02_runner.py` does not invoke ESLint (`e02_runner_executes_eslint: false`). Additionally, `e02_runner.py` records hardcoded `tool_version="isolated-docker"` instead of actual Ruff / Node tool versions.
- **Required Correction:** Either accurately remove `eslint` from claimed active E02 operations (stating `node --check` + static `tsconfig.json`) or genuinely execute isolated `eslint --no-eslintrc` inside `DockerSandbox`, and record real tool versions (`ruff --version`, `node --version`) on every diagnostic/evidence record.

---

### MAJOR-02 — Unbounded JUnit XML Input Size & Mixed SAST/E02 Metric Label in UI
- **Locations:**
  - `backend/app/engineering/orchestrator.py:55-80` (`parse_junit_xml_results`)
  - `frontend/src/pages/Subsystems/CodeIntelligencePage.tsx:91`
- **Defect:** `parse_junit_xml_results()` passes arbitrary `xml_text` directly to `DefusedET.fromstring()` without a byte-size guard (risk of memory exhaustion on oversized test artifacts). In `CodeIntelligencePage.tsx:91`, the metric card displays `"SAST Findings"` for the combined E06 SAST + E02 code quality query, blurring the separation between code quality diagnostics and security vulnerabilities.
- **Required Correction:** Enforce a bounded max size (e.g., `2 MiB`) in `parse_junit_xml_results()` raising a controlled `ValueError`, and display separate `"Code Quality (E02)"` and `"SAST Findings (E06)"` counts in `CodeIntelligencePage.tsx`.
