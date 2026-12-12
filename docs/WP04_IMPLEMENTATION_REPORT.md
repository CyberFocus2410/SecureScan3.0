# WP-04 — Implementation Report

**Disposition:** `WP04_IMPLEMENTED_READY_FOR_REVIEW`  
**Branch:** `wo/wp04-engineering-assurance`  
**Accepted Base:** `4a8640f4e69d1117e4c9080fce82e359b1767e7b` (`WP03_ACCEPTED_FUNCTIONAL_FRONTEND`)  

## 1. Per-Engine Dispositions

| Engine | Name | Disposition | Justification |
|---|---|---|---|
| **E02** | Code Quality Intelligence | **`OPERATIONAL_VERIFIED`** | Runs real offline `ruff check --isolated --no-cache --no-fix` + Python AST static quality + `node --check` + `tsconfig.json` quality inside WP-01 `DockerSandbox` (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--user=1000:1000`, `-v <repo>:/repo:ro`). Verified live across 4 synthetic Python/JS fixtures (`100%` match). |
| **E03** | Build Intelligence | **`IMPLEMENTED_RESTRICTED`** | Static manifest/lockfile validation, offline SHA-256 `DependencyCachePolicy`, deterministic build error classification, and fixture-verified orchestration implemented. Live arbitrary build execution remains fail-closed (`ISOLATION_UNAVAILABLE`) pending a dedicated microVM runtime (`firecracker`/`gvisor`/`kata`). |
| **E04** | Runtime Intelligence | **`IMPLEMENTED_RESTRICTED`** | Bounded startup/health/crash/log-redaction contract and fixture verification implemented. Live arbitrary customer app startup remains fail-closed (`ISOLATION_UNAVAILABLE`) pending a dedicated microVM runtime. |
| **E05** | Functional Testing | **`IMPLEMENTED_RESTRICTED`** | Static test discovery (`0` tests -> `NO_TESTS_DISCOVERED`, never `Pass`) and `defusedxml` JUnit XML parsing implemented and verified. Live arbitrary customer test execution remains fail-closed (`ISOLATION_UNAVAILABLE`) pending a dedicated microVM runtime. |

## 2. Files Implemented & Modified

### New Backend Modules
- `backend/app/execution/app_isolation.py` — `AppIsolationProfile`, `probe_dedicated_app_runtime()`, `engineering_capabilities()`, `admit_engineering_operation()`, `inspect_dependency_cache()`
- `backend/app/engineering/contracts.py` — `EngineeringOutcome`, `EngineeringDiagnostic` (`is_security_vulnerability: Literal[False]`), `ResourceObservations`, `TestSuiteSummary`, `EngineeringStageResult`, `EngineeringAssessmentSummary`
- `backend/app/engineering/discovery.py` — Static `discover_repository_stack()` (strict `observed` vs `inferred` separation) + 10-language `LANGUAGE_SUPPORT_MATRIX`
- `backend/app/engineering/e02_runner.py` — Operational `run_e02_code_quality()` (Python AST + isolated Docker `ruff --isolated --no-cache` + Docker `node --check` + static `tsconfig.json`)
- `backend/app/engineering/orchestrator.py` — `run_e03_build_stage()`, `run_e04_runtime_stage()`, `run_e05_functional_stage()`, `parse_junit_xml_results()` (`defusedxml`), `persist_engineering_evidence_and_atlas()` (lease-fenced + Atlas observed nodes/edges), `run_engineering_pipeline()`
- `backend/app/engineering/__init__.py` — Package exports
- `backend/tests/unit/test_wp04_engineering_assurance.py` — 5 comprehensive unit/security/persistence/API tests

### Updated Backend, Registry & Frontend Files
- `backend/app/workers/audit_worker.py` — Integrated `run_engineering_pipeline()` + `persist_engineering_evidence_and_atlas()` into assessment pipeline with isolated error boundary and `audit.coverage_json["engineering"]`
- `backend/app/api/v1/workspace_views.py` — Added `GET /api/v1/platform/workspace/engineering` (`PROJECT_READ` default-deny)
- `engine-registry/registry.json` — Updated `E02`–`E05` adapters and explicit limitations while preserving default `state: "unavailable"`
- `frontend/src/types/openapi.generated.ts` — Regenerated OpenAPI TypeScript contract (`1210` lines)
- `frontend/src/services/workspaceApi.ts` — Added `fetchWorkspaceEngineering()` with `AbortSignal`
- `frontend/src/pages/Subsystems/CodeIntelligencePage.tsx` & `FunctionalTestingPage.tsx` — Wired live `/api/v1/platform/workspace/engineering` with `tenantQueryKey(...)`, 10-language matrix, and honest restriction states

## 3. Verification Summary

- **Complete safe backend baseline:** `1028 collected, 1006 passed, 22 skipped, 0 failed, 0 warnings` (exit `0`).
- **Focused WP-04 + OpenAPI + route-inventory + WP-02 registry (`-W error`):** `22 passed, 0 failed, 0 warnings`.
- **Live offline Docker E02 benchmark:** `4/4` synthetic fixtures passed inside `securescan-012b-static:local` (`--network=none`).
- **Frontend tests + `tsc --noEmit` + `vite build`:** All passed (exit `0`).
- **Preserved boundaries:** All `22` Class B/C deferrals, `H-012`, `H-013`, `H-014`, WP-01/WP-02/WP-03 security invariants, and clean git history intact.
