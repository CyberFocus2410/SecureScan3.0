# WP-04 — Dedicated Application Execution Isolation Contract

**Module:** `backend/app/execution/app_isolation.py`  
**Status:** Enforced Fail-Closed (microVM runtime not yet provisioned in local environment)

## 1. Trust Boundary Separation

WP-01 established an offline static scanner sandbox (`DockerSandbox` with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=1000:1000`, `-v <worktree>:/repo:ro`).

**WP-01 static container isolation does NOT authorize arbitrary customer application builds, startup scripts, or test suites (E03–E05).** Customer `Makefile`, `setup.py`, `package.json` lifecycle scripts, application entrypoints, and test code are fully untrusted arbitrary code execution surfaces.

Therefore, WP-04 enforces a **separate dedicated application execution trust boundary**:
- **E02 (Code Quality):** Permitted inside WP-01 offline `DockerSandbox` because it executes only platform-approved static tools (`ruff check --isolated --no-cache --no-fix`, `node --check`) against a read-only `/repo:ro` mount with `--network=none`. It never executes repository scripts or imports customer modules.
- **E03 (Build), E04 (Runtime), E05 (Functional Tests):** Require a verified dedicated microVM / hardware-isolated sandbox runtime (`firecracker`, `gvisor`, or `kata`) explicitly enabled via `APP_EXECUTION_ENABLED=true` and `APP_EXECUTION_RUNTIME=<runtime>` with binary/runtime probe verification (`probe_dedicated_app_runtime()`).

## 2. `AppIsolationProfile` Mandatory Invariants

Defined in `backend/app/execution/app_isolation.py` (`ConfigDict(extra="forbid", frozen=True)`):

| Property | Value / Bound | Purpose |
|---|---|---|
| `runtime_class` | `firecracker` \| `gvisor` \| `kata` | Rejects bare `runc` / host subprocess |
| `disposable` | `True` (Literal) | Destroyed after every assessment attempt |
| `non_root_uid` | `>= 1000` (default `1000`) | Non-privileged customer process |
| `docker_socket_mounted` | `False` (Literal) | Zero container-daemon control access |
| `control_plane_credentials_mounted` | `False` (Literal) | Zero API/DB/Redis/cloud credentials |
| `source_mount_readonly` | `True` (Literal) | `/repo` mounted read-only |
| `writable_build_dir` | `/tmp/build` (bounded tmpfs) | Isolated ephemeral build scratch |
| `network_mode` | `"none"` (Literal default) | Offline-only unless explicitly mediated |
| `host_subprocess_allowed` | `False` (Literal) | Direct host execution permanently forbidden |
| `memory_limit_mb` | `128..4096` (default `1024`) | Bounded memory quota |
| `cpu_limit` | `0.25..4.0` (default `1.0`) | Bounded CPU quota |
| `pids_limit` | `16..512` (default `128`) | Fork-bomb protection |
| `timeout_seconds` | `10..600` (default `180`) | Hard wall-clock deadline |

## 3. Admission Gate (`admit_engineering_operation`)

Every engineering operation passes through `admit_engineering_operation(db, principal=..., organization_id=..., project_id=..., operation=...)`:
1. **Authentication & Tenant Scope:** Rejects `principal is None`, missing `organization_id`, or missing `project_id` (`AUTHORIZATION_REQUIRED`).
2. **Centralized RBAC (`require_authorized`):**
   - `DISCOVERY` requires `Permission.PROJECT_READ`.
   - `CODE_QUALITY`, `APP_BUILD`, `APP_RUNTIME`, `APP_FUNCTIONAL_TEST` require `Permission.ASSESSMENT_EXECUTE`.
   - Viewers/auditors lacking `ASSESSMENT_EXECUTE` are denied (`AUTHORIZATION_DENIED`) even if execution is enabled.
3. **Independent Capability Gate:**
   - `CODE_QUALITY` verifies WP-01 static isolation (`execution_capabilities()["static"] == "AVAILABLE"`).
   - `APP_BUILD`, `APP_RUNTIME`, `APP_FUNCTIONAL_TEST` verify `probe_dedicated_app_runtime()`. When unavailable, returns `admitted=False` with `ISOLATION_UNAVAILABLE`.
   - Administrators (`org_owner`) **cannot** bypass `ISOLATION_UNAVAILABLE`.

## 4. Offline Dependency Cache Policy (`DependencyCachePolicy`)

To prevent arbitrary internet downloads during isolated builds:
- `inspect_dependency_cache(ecosystem, cache_root)` checks for an operator-provisioned offline cache under `cache_root/<ecosystem>/manifest.sha256`.
- Every listed artifact's SHA-256 digest is verified before mount (`mount_spec = "/dep-cache/<ecosystem>:ro"`).
- Missing cache directory -> `unavailable` (`DEPENDENCY_UNAVAILABLE`).
- Digest mismatch or missing artifact -> `integrity_failed` (execution denied).
- Live public package-registry fetches (`pypi.org`, `registry.npmjs.org`, etc.) are **disabled** by default.
