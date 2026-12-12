# WP-04A Execution Checklist

**Branch:** `wo/wp04-engineering-assurance`  
**Reviewed Candidate:** `f97369f8eb7b4428eaa8f7055267d7abcf18c945`  
**Independent Review Checkpoint:** `1f938a035f862414a9c84ff1e1057b24d58490f2`  
**Accepted WP-03 Checkpoint:** `4a8640f4e69d1117e4c9080fce82e359b1767e7b`  
**Disposition:** **`WP04A_READY_FOR_INDEPENDENT_CLOSURE`**

- [x] **Task 00 — Establish baseline:** Verified Git ancestry, clean tree, and created `WP04A_EXECUTION_CHECKLIST.md`.
- [x] **Task 01 — Correct E02 execution failure semantics (BLOCKER-01):** Fixed Ruff exit 2/timeout/malformed JSON and Node timeout/infra failure handling in `e02_runner.py`.
- [x] **Task 02 — Correct dedicated application runtime admission (BLOCKER-02):** Removed version-only microVM readiness in `app_isolation.py`; added distinct per-backend contracts and functional executor requirement.
- [x] **Task 03 — Correct actual audit pipeline integration (BLOCKER-03):** Switched `audit_worker.py` to resolved `target_dir` for non-web-only audits; added `execute_scan_pipeline(worktree_dir=None)` E2E test.
- [x] **Task 04 — Restore authoritative ExecutionContext & lease fencing (BLOCKER-03):** Propagated `job_id`, `worker_id`, `lease_id`, `attempt` through `audit_worker.py` → `run_engineering_pipeline()` → `run_e02_code_quality()` → `DockerSandbox.execute()`; enforced `_assert_valid_lease_fence(...)` before persistence.
- [x] **Task 05 — Correct worker error handling (BLOCKER-03):** Replaced undefined `logger.warning` with `logging.getLogger("securescan.worker").warning`; preserved lease/cancel propagation and recorded explicit engineering failure state.
- [x] **Task 06 — Correct tool capability & version metadata (MAJOR-01):** Removed unexecuted `eslint` claims from JS/TS matrix/capabilities; recorded real `ruff 0.17.6`, `node v18.20.4`, and `python-3.11.9-ast` versions.
- [x] **Task 07 — Bound JUnit XML processing (MAJOR-02):** Enforced 2 MiB max byte limit + root/testcase budget in `parse_junit_xml_results()` while preserving `defusedxml`.
- [x] **Task 08 — Correct frontend engineering metrics (MAJOR-02):** Added `engine`/`engine_counts` to `WorkspaceFindingsResponse`, regenerated `openapi.generated.ts`, and separated E02 Code Quality vs. E06 SAST counts in `CodeIntelligencePage.tsx`.
- [x] **Task 09 — Preserve original benchmarks & add focused regressions:** Re-ran 4 original E02 fixtures (`15`, `0`, `2`, `0`) + added all 19 tracked regression tests in `test_wp04a_engineering_remediation.py`.
- [x] **Task 10 — Verify actual engineering evidence persistence:** Verified real `execute_scan_pipeline(worktree_dir=None)` persistence (`FindingModel`, `EvidenceModel`, `ScannerRunModel`, `AtlasNode`, `AtlasEdge`), authoritative Docker labels, and stale-lease rejection.
- [x] **Task 11 — Execute consolidated verification:** All WP-04R reproductions closed, focused suites passed (`-W error`), frontend tests/`tsc`/`vite build` passed, complete safe backend baseline passed (`1033 collected, 1011 passed, 22 skipped, 0 failed, 0 warnings`).
- [x] **Task 12 — Deliverables & local commit:** Finalized `WP04A_REGRESSION_RESULTS.md`, `WP04A_CANDIDATE_MANIFEST.md`, `PROGRESS.md`, `HANDOFF.md`, and committed locally on `wo/wp04-engineering-assurance`.
