# WP-04 — Build Intelligence (E03) & Runtime Diagnostics (E04) Contract

**Modules:** `backend/app/engineering/orchestrator.py`, `backend/app/engineering/contracts.py`, `backend/app/scanners/engineering/e03_build.py`  
**Disposition:** `IMPLEMENTED_RESTRICTED` (fail-closed pending dedicated microVM runtime)

## 1. E03 Build Intelligence Contract

### 1.1 Static Manifest & Lockfile Analysis (Always Available, Zero Code Execution)
Reuses `validate_manifests_static()` from `backend/app/scanners/engineering/e03_build.py`:
- Detects malformed JSON/TOML manifests (`package.json`, `pyproject.toml`, `tsconfig.json`).
- Detects missing lockfiles when dependency manifests exist (`package.json` without `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`, etc.).
- Produces `EngineeringDiagnostic` records with `is_security_vulnerability=False` and canonical SHA-256 `evidence_digest`.

### 1.2 Live Build Execution Gate
- Invokes `probe_dedicated_app_runtime()` before any build command.
- When microVM isolation is unavailable (current local environment) and no controlled test executor fixture is supplied:
  - Returns `EngineeringOutcome.ISOLATION_UNAVAILABLE` with `customer_defect_vs_infra="infrastructure_unavailable"`.
  - Records any static manifest diagnostics alongside the honest restriction notice.
  - **Never** executes `pip install`, `npm install`, `npm run build`, `make`, or `setup.py` on the API host or inside a standard Docker container.
- When an offline dependency cache is required (`dep_cache_root` provided):
  - Calls `inspect_dependency_cache()`. Missing cache returns `DEPENDENCY_UNAVAILABLE`; corrupted SHA-256 manifest returns `INFRASTRUCTURE_ERROR` and blocks execution.

### 1.3 Deterministic Build Error Classification
When a controlled build executor (fixture or future microVM) returns a non-zero exit code:
- Reuses `classify_build_diagnostic()` to categorize syntax errors, missing imports/modules, type errors, dependency resolution errors, or OOM/timeout failures.
- Distinguishes `customer_defect` (broken customer build) from `infrastructure_unavailable` / `infrastructure_error` (missing microVM, timeout, OOM).
- Redacts all build logs at the parser boundary via `redact_text()` before persisting snippets or diagnostics.

## 2. E04 Runtime Diagnostics Contract

### 2.1 Fail-Closed Live Startup Gate
- Invokes `probe_dedicated_app_runtime()` before starting any customer application process.
- When microVM isolation is unavailable and no controlled fixture executor is supplied:
  - Returns `EngineeringOutcome.ISOLATION_UNAVAILABLE`, `execution_environment="microvm_required"`, `customer_defect_vs_infra="infrastructure_unavailable"`.

### 2.2 Bounded Startup, Health Check, Crash & Log Redaction Semantics
When a controlled runtime executor (fixture or future microVM) executes:
- Enforces bounded startup timeout and memory/CPU/PID limits from `AppIsolationProfile`.
- Evaluates structured runtime telemetry:
  - `startup_ok: False` or non-zero `exit_code` or `crash_signal` -> `EngineeringOutcome.RUNTIME_FAILURE` (`customer_defect`).
  - `health_status` outside `200..399` -> `EngineeringOutcome.RUNTIME_FAILURE` with `e04.runtime.health_check_failed` diagnostic.
  - `timed_out: True` -> `EngineeringOutcome.TIMEOUT` (`infrastructure_error` or bounded customer hang).
  - Clean startup + healthy response -> `EngineeringOutcome.COMPLETED_CLEAN` with `security_pass_implied=False`.
- **Mandatory Log Redaction:** Every stdout/stderr line and stack trace excerpt is passed through `redact_text()` so raw API keys, bearer tokens, database URIs, or secrets in application logs never reach DB, API responses, or UI.
- **No Unbounded Persistence:** Truncates captured log excerpts to bounded length and records `ResourceObservations(duration_ms, exit_code, timed_out, execution_environment)`.
