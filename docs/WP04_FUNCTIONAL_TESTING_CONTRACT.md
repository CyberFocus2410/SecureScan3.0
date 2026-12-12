# WP-04 — Functional Testing (E05) Contract

**Modules:** `backend/app/engineering/orchestrator.py`, `backend/app/engineering/contracts.py`, `backend/app/engineering/discovery.py`  
**Disposition:** `IMPLEMENTED_RESTRICTED` (static test discovery & JUnit XML parsing verified; arbitrary test execution fail-closed pending dedicated microVM runtime)

## 1. Zero-Test Honesty Invariant

**Zero discovered tests MUST NEVER produce `Pass` or `COMPLETED_CLEAN`.**
- `run_e05_functional_stage()` inspects `observed["test_files"]` from `discover_repository_stack(repo_root)`.
- If `len(test_files) == 0`, it immediately returns:
  - `outcome = EngineeringOutcome.NO_TESTS_DISCOVERED`
  - `applicable = True`
  - `execution_environment = "static_discovery"`
  - `customer_defect_vs_infra = "none"`
  - `security_pass_implied = False`
  - Explicit coverage limitation noting no test files were discovered.

## 2. Fail-Closed Execution Gate

When test files **are** discovered (`len(test_files) > 0`):
- Invokes `probe_dedicated_app_runtime()`.
- Without a verified dedicated microVM runtime (`firecracker` / `gvisor` / `kata`) and without a controlled unit-test fixture executor:
  - Returns `outcome = EngineeringOutcome.ISOLATION_UNAVAILABLE`
  - `execution_environment = "microvm_required"`
  - `customer_defect_vs_infra = "infrastructure_unavailable"`
  - Records the count of discovered test files without executing them on the host or inside an unapproved container.

## 3. Safe JUnit XML Parsing (`parse_junit_xml_results`)

When a controlled test runner produces JUnit XML output:
- Uses **`defusedxml.ElementTree`** exclusively (blocks XXE, entity expansion / billion-laughs DoS, and external DTD fetches).
- Extracts `TestSuiteSummary(total, passed, failed, errors, skipped, duration_seconds, failing_cases)`.
- Malformed or unsafe XML raises a controlled error classified as `PARSER_FAILURE` / `INFRASTRUCTURE_ERROR` — never silently converted to `Pass`.
- Failing test messages and stack traces are redacted via `redact_text()` at the parser boundary and converted into `EngineeringDiagnostic` records (`rule_id="e05.test.failure"`, `is_security_vulnerability=False`).
- Outcome mapping:
  - `total == 0` -> `NO_TESTS_DISCOVERED`
  - `failed > 0 or errors > 0` -> `TEST_FAILURE` (`customer_defect`)
  - `total > 0 and failed == 0 and errors == 0` -> `COMPLETED_CLEAN` (`security_pass_implied=False`)
  - `timed_out == True` -> `TIMEOUT`

## 4. Intensity Scaling

| Scan Intensity | E02 Code Quality | E03 Build | E04 Runtime | E05 Functional |
|---|---|---|---|---|
| `QUICK` | Runs (`OPERATIONAL_VERIFIED`) | Omitted (`intensity=QUICK`) | Omitted (`intensity=QUICK`) | Omitted (`intensity=QUICK`) |
| `STANDARD` | Runs (`OPERATIONAL_VERIFIED`) | Static manifest + gate | Omitted (`intensity=STANDARD`) | Static discovery + gate |
| `DEEP` | Runs (`OPERATIONAL_VERIFIED`) | Static manifest + gate | Gate evaluated | Static discovery + gate |
