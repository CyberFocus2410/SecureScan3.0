# WP-04 — Engineering Assurance Architecture

**Work Package:** WP-04 (Engineering Assurance, Build Intelligence, Runtime Diagnostics and Functional Testing)  
**Branch:** `wo/wp04-engineering-assurance`  
**Accepted Base:** `4a8640f4e69d1117e4c9080fce82e359b1767e7b` (`WP03_ACCEPTED_FUNCTIONAL_FRONTEND`)  

## 1. Purpose and Scope

WP-04 completes SecureScan 3.0's Engineering Assurance layer (`E02` Code Quality, `E03` Build Intelligence, `E04` Runtime Intelligence, `E05` Functional Testing) without weakening any accepted WP-01, WP-02, or WP-03 security boundaries.

Engineering assurance diagnostics are strictly separated from cybersecurity vulnerability findings:
- Every engineering diagnostic carries `is_security_vulnerability: false` (`Literal[False]`).
- Every engineering stage result carries `security_pass_implied: false` (`Literal[False]`).
- Passing code quality, build, runtime, or functional checks **never** implies a security pass or compliance certification.

## 2. Independent Per-Engine Dispositions

| Engine | Name | Disposition | Execution Boundary | Live Status |
|---|---|---|---|---|
| **E02** | Code Quality Intelligence | `OPERATIONAL_VERIFIED` | WP-01 `DockerSandbox` (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--user=1000:1000`) | Runs real `ruff check --isolated --no-cache --no-fix` + Python AST static quality + `node --check` + `tsconfig.json` quality checks |
| **E03** | Build Intelligence | `IMPLEMENTED_RESTRICTED` | Dedicated microVM required (`firecracker` / `gvisor` / `kata`) | Static manifest/lockfile validation + offline `DependencyCachePolicy` + typed build orchestration contracts implemented; arbitrary repository build execution fail-closed (`ISOLATION_UNAVAILABLE`) |
| **E04** | Runtime Intelligence | `IMPLEMENTED_RESTRICTED` | Dedicated microVM required (`firecracker` / `gvisor` / `kata`) | Bounded startup/health/crash/log-redaction contract & fixture verification implemented; arbitrary application startup fail-closed (`ISOLATION_UNAVAILABLE`) |
| **E05** | Functional Testing | `IMPLEMENTED_RESTRICTED` | Dedicated microVM required (`firecracker` / `gvisor` / `kata`) | Static test discovery + `defusedxml` JUnit XML parser + `NO_TESTS_DISCOVERED` semantics implemented; arbitrary test execution fail-closed (`ISOLATION_UNAVAILABLE`) |

## 3. Existing WO-07 Module Inventory & Reuse

Before implementing WP-04, all existing modules under `backend/app/scanners/engineering/` were inventoried:
- `backend/app/scanners/engineering/base.py`: Existing base dataclasses (`EngineeringEngine`, `EngineeringResult`).
- `backend/app/scanners/engineering/e01_code_quality.py`, `e02_complexity.py`: Retained for backwards compatibility.
- `backend/app/scanners/engineering/e03_build.py`: **Reused directly** by WP-04 (`validate_manifests_static`, `classify_build_diagnostic`) for static manifest/lockfile analysis and deterministic build error classification.
- `backend/app/scanners/engineering/e04_runtime.py`, `e05_functional.py`: Existing interfaces preserved; WP-04 adds typed contracts (`backend/app/engineering/contracts.py`) and fail-closed microVM orchestration (`backend/app/engineering/orchestrator.py`).

## 4. Pipeline Architecture

```
Repository Worktree (Read-Only)
        │
        ▼
[1] Static Discovery (backend/app/engineering/discovery.py)
    ├── Observed facts: files, manifests, lockfiles, entrypoints, test files, CI workflows
    └── Inferred facts: languages, frameworks, runtime hints (strictly separated from observed)
        │
        ▼
[2] E02 Code Quality (backend/app/engineering/e02_runner.py) — OPERATIONAL_VERIFIED
    ├── Python AST: syntax, cyclomatic complexity >= 10, oversized functions > 80 lines, unreachable code, duplicate function bodies
    ├── Isolated Docker Ruff: `ruff check --isolated --no-cache --no-fix --select E,F,W,B,UP --output-format json /repo`
    ├── Isolated Docker JS syntax: `node --check /repo/<file>`
    └── Static TypeScript config: `tsconfig.json` strictness & JSON validity
        │
        ▼
[3] E03 Build / E04 Runtime / E05 Functional (backend/app/engineering/orchestrator.py) — IMPLEMENTED_RESTRICTED
    ├── Admission gate: `admit_engineering_operation()` (RBAC + `probe_dedicated_app_runtime()`)
    ├── E03: Static manifest validation + `DependencyCachePolicy` integrity check; live build blocked -> `ISOLATION_UNAVAILABLE`
    ├── E04: Bounded startup/health/crash/redaction contract; live startup blocked -> `ISOLATION_UNAVAILABLE`
    └── E05: Static test discovery (`0` tests -> `NO_TESTS_DISCOVERED`, never Pass) + `defusedxml` JUnit parser; live execution blocked -> `ISOLATION_UNAVAILABLE`
        │
        ▼
[4] Evidence & Atlas Persistence (`persist_engineering_evidence_and_atlas`)
    ├── Enforces `lease_valid=True` (`LEASE_FENCING_VIOLATION` on stale worker leases)
    ├── Persists `FindingModel` + `EvidenceModel` with canonical SHA-256 digests and parser-boundary secret redaction
    └── Persists observed `AtlasNode` (`application`, `build_config`, `test_artifact`) + `AtlasEdge` (`label="observed"`)
```

## 5. Worker, API, Registry, and Frontend Integration

- **Worker (`backend/app/workers/audit_worker.py`):** Invokes `run_engineering_pipeline()` + `persist_engineering_evidence_and_atlas()` after `intensity_coverage` inside an isolated error boundary so engineering failures never abort cybersecurity scanning. Persists structured summary into `audit.coverage_json["engineering"]`.
- **Workspace API (`backend/app/api/v1/workspace_views.py`):** Adds `GET /api/v1/platform/workspace/engineering` protected by default-deny `PROJECT_READ` authorization and returning `capabilities`, `language_matrix` (10 languages), `latest_summary`, and `diagnostics`.
- **Engine Registry (`engine-registry/registry.json`):** Updates `E02`–`E05` adapter metadata and explicit limitations while preserving the WP-02 default `state: "unavailable"` invariant (`0` default active engines).
- **Frontend (`CodeIntelligencePage.tsx`, `FunctionalTestingPage.tsx`, `workspaceApi.ts`):** Queries `/api/v1/platform/workspace/engineering` using tenant-scoped `tenantQueryKey(...)` and `AbortSignal` propagation (preserving WP-03A cache isolation) and displays live E02 diagnostics, 10-language support matrix, and honest E03–E05 microVM restrictions.
