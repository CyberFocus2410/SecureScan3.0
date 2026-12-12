# WP-06 Execution Checklist — Advanced Atlas Intelligence

**Branch:** `wo/wp06-advanced-atlas-intelligence`  
**Accepted WP-05 Candidate:** `e479038b8138d7e9edbe22e94ac6d5c45323394d`  
**Accepted WP-05BR Checkpoint:** `33298643e74bc2e4b4a0196b2f98529f33eee3f3`  
**Final Verified Baseline:** `1065 collected, 1043 passed, 22 controlled deferrals, 0 failed, 0 warnings`  
**Current Migration:** `019_swarm_execution_leases`

- [x] **Task 00 — Establish accepted baseline:** Created branch `wo/wp06-advanced-atlas-intelligence`, verified WP-05 acceptance, created `WP06_EXECUTION_CHECKLIST.md`.
- [x] **Task 01 — Mandatory Atlas invariants:** Enforced all mandatory invariants (authoritative ownership, revision scoping, provenance, epistemic non-promotion, tenant boundaries, resource budgets, model read-only boundary) and verified with negative regression tests.
- [x] **Task 02 — Inventory existing Atlas implementation:** Audited `backend/app/models/atlas.py`, `backend/app/atlas/{graph,indexer,queries}.py`, `audit_worker.py`, `platform_synthesis.py`, and `frontend/src/pages/Platform/AtlasPage.tsx`.
- [x] **Task 03 & 04 — Canonical graph ontology, identity & provenance:** Extended `backend/app/atlas/graph.py` with `ONTOLOGY_VERSION="wp06.v1"`, 31 validated node types, 18 canonical + backward-compatible legacy relation types, `AtlasObservationModality`, and `AtlasGraphBudgets`.
- [x] **Task 05–11 — Extraction, language analysis, dependency, API, DB, bounded data-flow & trust boundaries:** Implemented `extract_bounded_static_dataflow()` and `discover_trust_boundaries()` in `backend/app/atlas/intelligence.py` with strict `inferred` / `inferred_static` labeling.
- [x] **Task 12–16 — Finding association, correlation, defensive risk paths, blast radius & revision comparison:** Implemented `associate_findings_to_graph()`, `correlate_graph_findings()`, `analyze_defensive_risk_paths()` (`POTENTIAL_PATH`, `exploitability_confirmed=False`), cycle-safe `analyze_blast_radius()`, and immutable `compare_revisions()`.
- [x] **Task 17 & 18 — Persistence, lease fencing & assessment pipeline integration:** Implemented `persist_atlas_with_fence()` (`AtlasLeaseFencingError`) and wired WP-06 Atlas intelligence into `backend/app/workers/platform_synthesis.py`.
- [x] **Task 19 & 20 — Swarm Tool Gateway & authorized Atlas APIs:** Added 5 read-only typed Atlas operations in `backend/app/swarm/intelligence.py`, added 6 bounded `PROJECT_READ` `/api/v1/platform/atlas/*` endpoints in `backend/app/api/v1/platform.py`, and regenerated `frontend/src/types/openapi.generated.ts`.
- [x] **Task 21 & 22 — Interactive Atlas frontend & redacted graph exports:** Upgraded `frontend/src/pages/Platform/AtlasPage.tsx` and `frontend/src/services/platformApi.ts` with interactive bounded SVG + accessible table view, search/filters, neighborhood & blast-radius inspector, `POTENTIAL_PATH` risk paths, immutable revision diff, and redacted JSON export.
- [x] **Task 23–26 — 20-case benchmark, accuracy/perf metrics, security regressions & frontend verification:** Verified `17/17` focused WP-06/Atlas/OpenAPI/RBAC tests (`-W error`), frontend `npm test` + `tsc --noEmit` + `vite build`, and live local HTTP `200`/`401` (Chrome DevTools unavailability recorded honestly in `docs/WP06_BROWSER_VERIFICATION.md`).
- [x] **Task 27 & 28 — Consolidated regression verification & deliverables:** Ran complete safe backend baseline (`1065 collected, 1043 passed, 22 deferred, 0 failed, 0 warnings`), wrote all 17 `docs/WP06_*.md` deliverables, updated `autonomy/PROGRESS.md` & `HANDOFF.md`, generated `docs/WP06_CANDIDATE_MANIFEST.md`, and committed locally on `wo/wp06-advanced-atlas-intelligence`.
