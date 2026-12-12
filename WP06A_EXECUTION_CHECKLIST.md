# WP-06A Execution Checklist — Consolidated Atlas Graph Integrity, Persistence & Security Remediation

**Branch:** `wo/wp06-advanced-atlas-intelligence`  
**Reviewed Candidate:** `cdab73d6e63ebfa22c5a8a72867ec54b4eb1839e`  
**Independent Review Checkpoint:** `0304327d17ea84ea45d26fe89031359ef4db288c`  
**Accepted WP-05BR Checkpoint:** `33298643e74bc2e4b4a0196b2f98529f33eee3f3`  
**Final Verified Baseline:** `1069 collected, 1047 passed, 22 controlled deferrals, 0 failed, 0 warnings`  
**Migration Head:** `019_swarm_execution_leases`

- [x] **Task 00 — Establish baseline:** Verified HEAD `0304327d17ea84ea45d26fe89031359ef4db288c`, preserved `wp06r_independent_verify.py` and original reproductions, created `WP06A_EXECUTION_CHECKLIST.md`.
- [x] **Task 01 & 02 — Immutable revision-scoped persistence & mandatory production fencing (`BLOCKER-01`):** Wired `audit_worker.py` -> `platform_synthesis.py` -> `persist_atlas_with_fence(..., commit=False)` with mandatory authoritative lease validation and immutable revision-scoped storage (removed `replace_existing=True` and permissive `lease_check=None`).
- [x] **Task 03 — Verify historical persistence & concurrent fencing:** Verified `rev-1` preserved intact when `rev-2` runs through `materialize_platform_3_0_artifacts()`, and stale/omitted leases rejected with `ATLAS_LEASE_FENCING_VIOLATION`.
- [x] **Task 04, 05 & 06 — Epistemic provenance & static data-flow (`BLOCKER-02`):** Enforced `inferred_static`, heuristic/model/dataflow extractor, and unverified `runtime_observed` non-promotion in `AtlasEdgeData`; rewrote `extract_bounded_static_dataflow()` with statement-ordered AST walk, recognized DB/logger receiver validation, in-memory container exclusion, and strict `INFERRED` labeling.
- [x] **Task 07, 08 & 09 — Finding corroboration & structured dependency association (`BLOCKER-03`):** Required factual correspondence (same revision, line proximity `<= 5`, compatible category/rule family) for corroboration; restricted dependency matching to structured SCA findings with exact token-bounded package identity.
- [x] **Task 10 — Populated Atlas API serialization (`BLOCKER-04`):** Fixed `n.id`, `e.id`, `e.relation_type` in `get_platform_atlas()` (`platform.py:684,693,696`) and added populated-graph HTTP 200 API tests.
- [x] **Task 11 & 12 — Directional blast radius & validated revision identifiers (`MAJOR-01`):** Separated strictly directional downstream vs upstream traversal in `analyze_blast_radius()`; validated revision existence in `compare_revisions()` (HTTP 404 on nonexistent revisions).
- [x] **Task 13 & 14 — Swarm Atlas Tool Gateway agent allowlist & lease ownership (`MAJOR-02`):** Enforced `AGENT_PERMISSION_MATRIX` per-agent allowlists (rejecting `A24`) and mandatory active persisted Swarm execution lease ownership on `execute_typed_swarm_tool()`.
- [x] **Task 15 & 16 — Authenticated Playwright Chromium `/atlas` & end-to-end pipeline verification:** Verified `atlasGetStatus=200`, `alphaLoaded=true`, `betaLoaded=true`, `alphaLeakedToBeta=false`, `loggedOutToLogin=true`, `http500Count=0`, `pageErrors=[]`, `consoleErrors=[]`.
- [x] **Task 17 & 18 — Consolidated regression verification, deliverables & local commit:** Verified `27/27` focused `-W error`, `1069/1047/22/0/0` complete safe backend baseline, frontend tests/tsc/build, wrote all 10 `docs/WP06A_*.md` deliverables, updated `PROGRESS.md` & `HANDOFF.md`, generated `docs/WP06A_CANDIDATE_MANIFEST.md`, committed locally.
