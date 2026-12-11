# WP-04 Execution Checklist

**Branch:** `wo/wp04-engineering-assurance`  
**Accepted Base:** `4a8640f4e69d1117e4c9080fce82e359b1767e7b` (`WP03_ACCEPTED_FUNCTIONAL_FRONTEND`)  
**Disposition:** `WP04_IMPLEMENTED_READY_FOR_REVIEW`

- [x] **Task 00 — Establish accepted baseline:** Verified `WP03_ACCEPTED_FUNCTIONAL_FRONTEND` at `4a8640f4e69d1117e4c9080fce82e359b1767e7b`, created branch `wo/wp04-engineering-assurance`.
- [x] **Task 01 — Inventory existing engineering capabilities:** Audited `backend/app/scanners/engineering/` (`e01`–`e05`), reused `validate_manifests_static` and `classify_build_diagnostic`, probed `securescan-012b-static:local`.
- [x] **Task 02 — Dedicated application execution isolation:** Implemented `AppIsolationProfile`, `probe_dedicated_app_runtime()`, `admit_engineering_operation()`, and fail-closed microVM boundary in `backend/app/execution/app_isolation.py`.
- [x] **Task 03 — Offline dependency cache policy:** Implemented `inspect_dependency_cache()` with SHA-256 `manifest.sha256` verification and read-only `/dep-cache/<eco>:ro` mount spec.
- [x] **Task 04 — Static discovery & 10-language support matrix:** Implemented `discover_repository_stack()` (`observed` vs `inferred`) and `LANGUAGE_SUPPORT_MATRIX` (Python, JS, TS, Java, Go, Rust, C/C++, PHP, Ruby, C#).
- [x] **Task 05 — Operational E02 Code Quality:** Implemented `run_e02_code_quality()` running Python AST + isolated Docker `ruff check --isolated --no-cache --no-fix` + Docker `node --check` + `tsconfig.json` checks.
- [x] **Task 06–08 — E03 Build, E04 Runtime, E05 Functional Testing:** Implemented typed contracts (`contracts.py`) and fail-closed orchestration (`orchestrator.py`), including `NO_TESTS_DISCOVERED`, `defusedxml` JUnit XML parsing, and parser-boundary secret redaction.
- [x] **Task 09–11 — Evidence, Atlas, Lease Fencing & Worker Pipeline:** Wired `persist_engineering_evidence_and_atlas()` (`lease_valid=True` enforced, `is_security_vulnerability=False`, observed `AtlasNode`/`AtlasEdge`) and `audit_worker.py`.
- [x] **Task 12–15 — Registry, Workspace API, OpenAPI & Frontend:** Updated `engine-registry/registry.json` (preserving default `state: "unavailable"`), added `GET /api/v1/platform/workspace/engineering` (`PROJECT_READ`), regenerated `openapi.generated.ts`, and wired `CodeIntelligencePage.tsx` & `FunctionalTestingPage.tsx`.
- [x] **Task 16–19 — Focused Tests & Live Docker Benchmark:** Verified `5/5` WP-04 tests (`-W error`), OpenAPI/RBAC/WP-02 suites, live offline Docker E02 benchmark (`4/4` fixtures; caught and fixed `--no-cache` on `/repo:ro`), and frontend tests/`tsc`/build.
- [x] **Task 20 — Complete Safe Backend Baseline:** Executed once after final edits: `1028 collected, 1006 passed, 22 skipped, 0 failed, 0 warnings` (exit `0`).
- [x] **Task 21 — Documentation, Ledgers, Manifest & Local Commit:** All `docs/WP04_*.md` reports, `PROGRESS.md`, `HANDOFF.md`, and `docs/WP04_CANDIDATE_MANIFEST.md` finalized and committed locally on `wo/wp04-engineering-assurance`.
