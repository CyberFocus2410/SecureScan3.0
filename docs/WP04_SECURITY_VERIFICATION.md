# WP-04 — Security Verification Report

**Branch:** `wo/wp04-engineering-assurance`  
**Verification Date:** 2026-12-11

## 1. Security Boundaries Verified

| Control | Verification Method | Result |
|---|---|---|
| **Dedicated App Isolation Profile** | `test_app_isolation_profile_and_fail_closed_admission` | **PASS** — `AppIsolationProfile` enforces `disposable=True`, `non_root_uid>=1000`, `docker_socket_mounted=False`, `control_plane_credentials_mounted=False`, `source_mount_readonly=True`, `network_mode="none"`, `host_subprocess_allowed=False`. |
| **Fail-Closed E03–E05 Without microVM** | `test_app_isolation_profile_and_fail_closed_admission` + live pipeline | **PASS** — `APP_EXECUTION_ENABLED` unset/unverified forces `ISOLATION_UNAVAILABLE`; even `org_owner` with `EXECUTION_ENABLED=True` is denied on `APP_BUILD`/`APP_RUNTIME`/`APP_FUNCTIONAL_TEST`. |
| **RBAC Separation (Viewer vs Owner)** | `test_app_isolation_profile_and_fail_closed_admission` | **PASS** — Unauthenticated denied (`AUTHORIZATION_REQUIRED`); `viewer` denied on `APP_BUILD` (`AUTHORIZATION_DENIED`) even when `EXECUTION_ENABLED=True`; `org_owner` permitted on `DISCOVERY`. |
| **Offline Dependency Cache Integrity** | `test_dependency_cache_integrity_and_unavailable_policy` | **PASS** — Missing cache -> `unavailable`; valid `manifest.sha256` -> `verified` (`/dep-cache/python:ro`); tampered file -> `integrity_failed` (blocks execution). |
| **Lease Fencing on Persistence** | `test_lease_fencing_evidence_atlas_persistence_and_workspace_engineering_api` | **PASS** — `lease_valid=False` raises `PermissionError("LEASE_FENCING_VIOLATION")` and persists `0` rows; `lease_valid=True` persists `FindingModel`, `EvidenceModel`, `AtlasNode`, and `AtlasEdge`. |
| **Default-Deny Workspace Engineering API** | `test_lease_fencing_evidence_atlas_persistence_and_workspace_engineering_api` + `test_route_inventory_default_deny.py` | **PASS** — `GET /api/v1/platform/workspace/engineering` returns `401` unauthenticated, `403`/`404` for unrelated tenant user B, and `200` for authorized project member A. |
| **Parser-Boundary Secret Redaction** | `test_python_and_ts_benchmark_fixtures_and_e02_e05_outcomes` | **PASS** — Synthetic secrets in E04 crash logs / E02 snippets are redacted via `redact_text()` before persistence or return. |
| **Safe XML Parsing (No XXE)** | `parse_junit_xml_results()` (`defusedxml.ElementTree`) | **PASS** — External entities and DTD expansion blocked; malformed XML never converts to `Pass`. |
| **WP-01 Offline Docker E02 Isolation** | Live Docker run (`wp04_live_e02_verify.py`) | **PASS** — Executed inside `DockerSandbox` with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=1000:1000`, `-v <repo>:/repo:ro`, and authoritative `job_id`/`worker_id`/`attempt` labels. |
| **OpenAPI & Frontend Cache Isolation** | `test_phase026_openapi_contract.py` + `wp03a-cache-isolation.test.tsx` | **PASS** — Regenerated `openapi.generated.ts` in sync; `/code-intelligence` and `/functional-testing` use `tenantQueryKey(...)` and `AbortSignal`. |
| **WP-02 Engine Registry Invariant Preserved** | `test_wp02_capability_registry.py` (`11/11` passed, `-W error`) | **PASS** — All 24 engines synced; default `state: "unavailable"` (`0` default active engines) preserved; 105-tool catalog intact. |

## 2. Focused Security & Contract Suites Executed

- `backend/tests/unit/test_wp04_engineering_assurance.py` — **5 passed, 0 failed, 0 warnings** (`-W error`)
- `backend/tests/integration/test_phase026_openapi_contract.py` — **4 passed, 0 failed, 0 warnings** (`-W error`)
- `backend/tests/security/test_route_inventory_default_deny.py` — **2 passed, 0 failed, 0 warnings** (`-W error`)
- `backend/tests/unit/test_wp02_capability_registry.py` — **11 passed, 0 failed, 0 warnings** (`-W error`)
- Frontend security & cache isolation suites (`phase026-security.test.tsx`, `wp03-subsystems.test.tsx`, `wp03a-cache-isolation.test.tsx`) + `tsc --noEmit` + `vite build` — **ALL PASSED (exit 0)**
