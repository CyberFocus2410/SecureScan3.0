# WP-04AR — Final Targeted Independent Closure Report

**Final Disposition:** **`WP04_ACCEPTED_RESTRICTED_ENGINEERING_ASSURANCE`**  
**WP-05 Readiness:** **`READY_TO_START`** (not started)  
**Branch:** `wo/wp04-engineering-assurance`  
**Accepted Remediation Candidate:** `2d8585c59f4f18ead0c2e4f053aae4277616ca96`  
**Preserved WP-04R Review Checkpoint:** `1f938a035f862414a9c84ff1e1057b24d58490f2`  
**Preserved Original WP-04 Candidate:** `f97369f8eb7b4428eaa8f7055267d7abcf18c945`  
**Preserved WP-03 Acceptance Checkpoint:** `4a8640f4e69d1117e4c9080fce82e359b1767e7b`  
**Application Source Modified During Closure:** **None (`0` source files edited)**  
**Closure Date:** 2026-12-12

---

## 1. Per-Engine Accepted Dispositions

| Engine | Name | Accepted Disposition | Verified Operational Scope & Restrictions |
|---|---|---|---|
| **E02** | Code Quality Intelligence | **`OPERATIONAL_VERIFIED`** *(within supported scope)* | Real offline WP-01 `DockerSandbox` (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--user=1000:1000`, `-v <repo>:/repo:ro`): Python linting (`ruff --isolated --no-cache`), Python AST quality (`python-3.11.9-ast`), JavaScript syntax checking (`node --check`), and static `tsconfig.json` config inspection. No ESLint, `mypy`, or `tsc` claimed. |
| **E03** | Build Intelligence | **`IMPLEMENTED_RESTRICTED`** | Static manifest/lockfile validation, offline SHA-256 `DependencyCachePolicy`, and deterministic error classification verified; live arbitrary customer builds strictly fail-closed (`ISOLATION_UNAVAILABLE`, `H-015`). |
| **E04** | Runtime Intelligence | **`IMPLEMENTED_RESTRICTED`** | Bounded startup/health/crash/log-redaction contracts verified on controlled fixtures; live arbitrary application startup strictly fail-closed (`ISOLATION_UNAVAILABLE`, `H-015`). |
| **E05** | Functional Testing | **`IMPLEMENTED_RESTRICTED`** | Static test discovery (`0` tests → `NO_TESTS_DISCOVERED`, never `Pass`) and bounded (`2 MiB`, `50,000` testcases) `defusedxml` JUnit XML parsing verified; live arbitrary customer test execution strictly fail-closed (`ISOLATION_UNAVAILABLE`, `H-015`). |

---

## 2. Independent Verification of All WP-04R Defect Closures

| Defect | Closure Status | Independent Verification Evidence |
|---|---|---|
| **BLOCKER-01** (E02 failure/timeout masking) | **CLOSED** | Independently re-ran preserved reproductions (`wp04ar_closure_verify.py`): Ruff exit 2 → `ERROR (exit=2)`, Ruff timeout → `TIMEOUT (exit=-1)`, Ruff malformed JSON → `ERROR (malformed)`, Node Docker infra error (exit 125) → `ERROR (0 syntax_diags)`. Confirmed partial execution preserves valid AST findings while reporting incomplete `ERROR`. |
| **BLOCKER-02** (Version-only microVM probe) | **CLOSED** | Independently re-ran `APP_EXECUTION_ENABLED=true`, `APP_EXECUTION_RUNTIME=firecracker` with mocked `firecracker --version` exit `0`: `probe_dedicated_app_runtime()` returned `(False, "unverified", ...)`; `engineering_capabilities()` kept E03/E04/E05 `UNAVAILABLE` / `IMPLEMENTED_RESTRICTED`. Confirmed distinct `BACKEND_ISOLATION_CONTRACTS` for `firecracker` (`hardware_kvm_microvm`), `gvisor` (`userspace_kernel_sentry`), and `kata` (`hardware_vm_oci_runtime`). |
| **BLOCKER-03** (`audit_worker.py` pipeline bypass, unfenced lease, undefined `logger`, dropped `ExecutionContext`) | **CLOSED** | Verified `test_audit_worker_pipeline_worktree_none_stale_lease_exception_and_distinct_metrics` and `test_execution_context_propagation_into_docker_sandbox` (`45 passed`, `-W error`): real `execute_scan_pipeline(worktree_dir=None)` executes E02 against resolved `target_dir`, skips web-only audits (`not is_web_only`), persists `FindingModel`, `EvidenceModel`, `ScannerRunModel`, `AtlasNode`, `AtlasEdge`, and `coverage_json["engineering"]`; `DockerSandbox.build_container_cmd()` emits authoritative `--label securescan.job_id/worker_id/lease_id/attempt` + `--network=none`; `_assert_valid_lease_fence(...)` runs inside the same SQLAlchemy session immediately prior to `persist_engineering_evidence_and_atlas()` + `db.commit()` and rolls back on `_StaleLeaseFencedError` (`0` E02 rows persisted); `logging.getLogger("securescan.worker")` handles controlled engineering exceptions without `NameError` while preserving independent security findings. |
| **MAJOR-01** (Unexecuted `eslint` claim & `"isolated-docker"` version) | **CLOSED** | Verified `js_claims_eslint=False`, `ts_claims_eslint=False`, `"eslint"` absent from `engineering_capabilities()["code_quality"]["reason"]`; real tool versions recorded (`ruff 0.17.6`, `node v18.20.4`, `python-3.11.9-ast`) with explicit `"unknown"` fallback + limitation when a version probe cannot complete under load (never `"isolated-docker"`). |
| **MAJOR-02** (Unbounded JUnit XML & mixed SAST/E02 UI metric) | **CLOSED** | Verified `MAX_JUNIT_XML_BYTES = 2,097,152` (2 MiB), `MAX_JUNIT_TESTCASES = 50,000`, `<testsuite>`/`<testsuites>` root validation, `defusedxml` XXE blocking, and `JUNIT_XML_TOO_LARGE` rejection above boundary; verified `WorkspaceFindingsResponse` exposes `engine` and `engine_counts` in sync with `openapi.generated.ts`, and `CodeIntelligencePage.tsx` separates `"Code Quality (E02)"` from `"SAST Findings (E06)"`. |

---

## 3. Candidate Integrity & Baseline Reuse

- **Git Ancestry:** `2d8585c59f4f18ead0c2e4f053aae4277616ca96` → `1f938a035f862414a9c84ff1e1057b24d58490f2` → `f97369f8eb7b4428eaa8f7055267d7abcf18c945` → `4a8640f4e69d1117e4c9080fce82e359b1767e7b` (exact match, clean working tree).
- **Candidate Manifest:** `18/18` SHA-256 hashes in `docs/WP04A_CANDIDATE_MANIFEST.md` verified with `0` mismatches.
- **Preserved Complete Baseline (unmodified app source):** `1033 collected, 1011 passed, 22 controlled deferrals, 0 failed, 0 warnings` (`exit 0`) + passing frontend tests/typecheck/build (`1684 modules`, `exit 0`).
- **Preserved Invariants:** All `22` Class B/C deferrals, `H-012` through `H-015`, 105-tool taxonomy, and accepted WP-01–WP-03 security boundaries intact.
