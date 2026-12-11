# WP-04R — Independent Isolation & Security Verification Record

**Candidate:** `f97369f8eb7b4428eaa8f7055267d7abcf18c945`  
**Disposition:** `WP04_BLOCKED`

## 1. WP-01 Static Quality Isolation (Task 02)

- **Verified Controls:**
  - `e02_runner.py` invokes `DockerSandbox.execute(...)` with `network="none"`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=1000:1000`, `-v <repo>:/repo:ro`.
  - Ruff runs with `--isolated --no-cache --no-fix` (ignoring untrusted repo `pyproject.toml`/`ruff.toml` plugins/settings).
  - `node --check` parses JavaScript syntax without executing repository code.
- **Demonstrated Defect (BLOCKER-03):**
  - `e02_runner.py:288,365` hardcodes `"worker_id": "e02-worker"` and `"attempt": 1`, and omits `"lease_id"`, breaking authoritative `ExecutionContext` propagation (`securescan.worker_id`, `securescan.lease_id`, `securescan.attempt`) required by WP-01A/B.

## 2. Dedicated Application Execution Isolation (Task 03)

- **Verified Controls:**
  - `AppIsolationProfile` enforces `disposable=True`, `non_root_uid>=1000`, `docker_socket_mounted=False`, `control_plane_credentials_mounted=False`, `source_mount_readonly=True`, `network_mode="none"`, `host_subprocess_allowed=False`.
  - Default environment (with `APP_EXECUTION_ENABLED` unset) keeps E03–E05 fail-closed (`ISOLATION_UNAVAILABLE`), including against `org_owner` when `EXECUTION_ENABLED=True`.
  - `inspect_dependency_cache()` rejects missing caches, path traversal, and SHA-256 mismatches.
- **Demonstrated Defect (BLOCKER-02):**
  - `probe_dedicated_app_runtime()` (`backend/app/execution/app_isolation.py:97-113`) relies solely on `shutil.which(binary)` + `[binary, "--version"]` exit `0`.
  - Concrete reproduction (`wp04r_repro_b2_b3.py`) proved that a version-only `firecracker --version` exit `0` flips `probe_dedicated_app_runtime()` to `(True, "firecracker", ...)` and advertises `app_build`, `app_runtime`, and `app_functional_test` as `AVAILABLE` / `OPERATIONAL_VERIFIED` despite zero functional microVM isolation verification and zero live microVM executor in `orchestrator.py`.

## 3. API & Frontend Tenant Isolation (Task 08)

- `GET /api/v1/platform/workspace/engineering` enforces `PROJECT_READ` default-deny (`401` unauthenticated, `403`/`404` cross-tenant, `200` authorized).
- `CodeIntelligencePage.tsx` and `FunctionalTestingPage.tsx` preserve `tenantQueryKey(...)` and `AbortSignal` propagation (WP-03A cache isolation intact).
- **MAJOR-02:** `CodeIntelligencePage.tsx:91` labels the combined E02 + E06 count `"SAST Findings"`.
