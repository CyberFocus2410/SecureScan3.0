# WP-06R Independent Advanced Atlas Intelligence and Graph Security Review

**Disposition:** `WP06_BLOCKED`  
**WP-07 Status:** `NOT_READY` (do not start WP-07 until all 4 blockers and 2 majors are remediated and independently closed)  
**Branch:** `wo/wp06-advanced-atlas-intelligence`  
**Reviewed Candidate:** `cdab73d6e63ebfa22c5a8a72867ec54b4eb1839e`  
**Parent (Accepted WP-05BR):** `33298643e74bc2e4b4a0196b2f98529f33eee3f3` (WP-05B application: `e479038b8138d7e9edbe22e94ac6d5c45323394d`)  
**Alembic Head:** `019_swarm_execution_leases` (unchanged)  
**Application Source Modified During Review:** `0` files

---

## 1. Candidate Integrity & Regression Verification (Tasks 00 & 20)

| Check | Result |
|---|---|
| Git ancestry (`33298643e74bc2e4b4a0196b2f98529f33eee3f3` and `e479038b8138d7e9edbe22e94ac6d5c45323394d` are ancestors of `HEAD`) | PASS (`True`) |
| Working tree clean prior to review | PASS |
| `docs/WP06_CANDIDATE_MANIFEST.md` SHA-256 verification | PASS (`28/28` matched, `0` mismatches) |
| Alembic migration head | PASS (`019_swarm_execution_leases`) |
| Targeted WP-03A/WP-04A/WP-05B/WP-06/Atlas/OpenAPI/RBAC regression suite (`-W error`) | PASS (`36 passed in 236.97s`, `0` warnings, exit `0`) |
| Reported WP-06 full baseline reused (application source unchanged) | `1065 collected, 1043 passed, 22 controlled deferrals, 0 failed, 0 warnings` |

---

## 2. Demonstrated Blockers (4) and Major Defects (2)

### BLOCKER-01 — Production Assessment Pipeline Bypasses Fenced Persistence & Destroys Historical Revisions (Tasks 12, 13, 14)
- **Locations:**
  - `backend/app/workers/platform_synthesis.py:142-149`
  - `backend/app/workers/audit_worker.py:1067-1085`
  - `backend/app/atlas/intelligence.py:545-565, 655`
- **Reproducible Evidence (`wp06r_independent_verify.py`, `repro1_pipeline_fencing_and_immutability`):**
  - `materialize_platform_3_0_artifacts()` bypasses `persist_atlas_with_fence()` and calls `idx_res.graph.persist_to_db(..., replace_existing=True, commit=False)` with zero lease validation.
  - Running `rev-1` then `rev-2` through `materialize_platform_3_0_artifacts()` produced `v1_nodes_before_v2=8` -> `v1_nodes_after_v2=0`, `v2_nodes_after_v2=8` (`historical_rev1_destroyed_by_production_synthesis: true`).
  - `persist_atlas_with_fence()` defaults `lease_check: Callable[[], bool] | None = None`, allowing callers to persist with no lease validation (`persist_atlas_with_fence_allows_omitted_lease_check: true`).
- **Required Correction:**
  - Wire `platform_synthesis.py` and `audit_worker.py` to invoke authoritative transactional lease-fenced persistence bound to `ExecutionContext` / active DB lease (reusing WP-01/WP-04 `_assert_valid_lease_fence` semantics) and immutable revision-scoped storage (never `replace_existing=True` across revisions).
  - Remove permissive `lease_check=None` production bypass from `persist_atlas_with_fence()`.

### BLOCKER-02 — Epistemic Non-Promotion Violation in Static Data-Flow & `AtlasEdgeData` Modality Validation (Tasks 02 & 07)
- **Locations:**
  - `backend/app/atlas/intelligence.py:47-55, 194-196, 259-302`
  - `backend/app/atlas/graph.py:168-176, 243-295`
- **Reproducible Evidence (`wp06r_independent_verify.py`, `repro2` & `repro6`):**
  - Pure in-memory Python `def collect_users(user_id): seen = set(); seen.add(user_id); print(user_id)` produced `observed_flows=2`:
    - `function:pure.py:collect_users` `WRITES_TO` `database:static_sink:add` (`label="observed"`)
    - `function:pure.py:collect_users` `PROCESSES_DATA` `data_asset:log_sink:print` (`label="observed"`)
  - `AtlasEdgeData` accepted `label=AtlasEdgeLabel.OBSERVED` with `metadata={"modality": "inferred_static"}` when `extractor="custom_heuristic_v2"` (`inferred_static_modality_accepted_as_OBSERVED: true`).
- **Required Correction:**
  - Label heuristic static data-flow edges `AtlasEdgeLabel.INFERRED` (`modality="inferred_static"`) — never `OBSERVED` — and require recognized database/logger receiver patterns rather than bare `.add()`/`print()` name matching + unordered `ast.walk(fn)`.
  - Enforce in `AtlasEdgeData` that `metadata["modality"] == "inferred_static"` or heuristic/model extractor names can NEVER carry `label=AtlasEdgeLabel.OBSERVED`.

### BLOCKER-03 — False Corroboration of Unrelated Findings & Substring Dependency Matching (Task 09)
- **Locations:**
  - `backend/app/atlas/intelligence.py:468-474, 502-537`
- **Reproducible Evidence (`wp06r_independent_verify.py`, `repro3`):**
  - Completely unrelated findings in `app/big.py` (`ruff` `F401` line 1 vs `gitleaks` `generic-api-key` line 450) were correlated together solely for sharing a file (`unrelated_findings_correlated_same_file: true`).
  - An `open-redirect` finding (`"Unvalidated redirect vulnerability"`, `app/other.py`) was linked as `OBSERVED` (`AFFECTED_BY`, `method="package_identity"`) to dependency `dep:re` because `"re"` is a substring of `"redirect"`.
- **Required Correction:**
  - Replace naive substring dependency matching (`dep_name in title_low`) with exact/token-bounded package identity matching scoped to SCA/dependency findings only.
  - Require factual correspondence (overlapping line range / same category/CWE / explicit corroborated rule class) before classifying findings as corroborated; separate co-located unrelated findings from corroboration.

### BLOCKER-04 — Live HTTP 500 Crash on `GET /api/v1/platform/atlas` Breaks Authenticated `/atlas` Browser Workflow (Tasks 15 & 18)
- **Location:** `backend/app/api/v1/platform.py:682-703`
- **Reproducible Evidence (Playwright `1.65.2` Chromium against live `127.0.0.1:3000/atlas` -> `127.0.0.1:8800`):**
  - `GET /api/v1/platform/atlas` crashed with HTTP 500 (`AttributeError: 'AtlasNode' object has no attribute 'node_id'`) on every project with persisted Atlas nodes (`alphaLoaded=false`, `betaLoaded=false`, 3x HTTP 500 console errors).
  - Line 684 uses `n.node_id` (should be `n.id`), line 693 uses `e.edge_id` (should be `e.id`), line 696 uses `e.relationship` (should be `e.relation_type`).
- **Required Correction:**
  - Fix all three ORM attribute references in `get_platform_atlas()`, add a populated-graph integration test for `GET /api/v1/platform/atlas`, and verify `/atlas` end-to-end in authenticated Playwright Chromium with zero 500s and confirmed project-switch isolation.

### MAJOR-01 — Undirected Blast-Radius Leakage & Unvalidated Revision Identifiers (Tasks 11 & 12)
- **Locations:** `backend/app/atlas/intelligence.py:977-1018` and `1038-1105`
- **Reproducible Evidence (`wp06r_independent_verify.py`, `repro4`):**
  - `analyze_blast_radius(target_node_key="route:A")` leaked unrelated `route:B` (`direction="upstream"`, `hop_distance=2`) into `potential_downstream_impact` via `route:A -> shared.py <- route:B`.
  - `compare_revisions(base_revision="nonexistent-rev-999", target_revision="also-nonexistent-888")` returned HTTP 200 empty diff instead of rejecting nonexistent revisions.
- **Required Correction:**
  - Separate directed downstream impact (`successors`) from upstream dependent impact (`predecessors`) without reversing direction mid-traversal.
  - Reject nonexistent/invalid `base_revision` or `target_revision` identifiers in `compare_revisions()` (and `/api/v1/platform/atlas/compare` with HTTP 404/400) and support optional `repository_id` scoping.

### MAJOR-02 — Swarm Tool Gateway Atlas Ops Lack Agent-Specific Allowlist & Execution Ownership Check (Task 16)
- **Location:** `backend/app/swarm/intelligence.py:433-511`
- **Reproducible Evidence (`wp06r_independent_verify.py`, `repro5`):**
  - `A24` was admitted to invoke `atlas_graph_summary` with zero agent-specific allowlist check (`a24_allowed_unrestricted_atlas_graph_summary: true`) and no active execution-lease check.
- **Required Correction:**
  - Enforce `AGENT_PERMISSION_MATRIX` agent-specific allowlists for all 5 `atlas_*` operations and bind `execute_typed_swarm_tool()` to active execution ownership when invoked in a Swarm run.

---

## 3. Verified Passing Controls (Preserved)

- Canonical ontology `wp06.v1`, 31 node types, canonical + legacy relation validation, and DB `CHECK` constraints.
- Default-deny authentication (`401`) and cross-tenant isolation (`403`/`404`) across all 6 `/api/v1/platform/atlas/*` endpoints and Swarm Tool Gateway.
- Secret redaction in `/api/v1/platform/atlas/export` (DB password & GitHub token verified redacted).
- Defensive risk-path `POTENTIAL_PATH` and `exploitability_confirmed=False` invariants.
- All 36 targeted WP-03A through WP-06 regression tests (`-W error`, `0` warnings) and all WP-01–WP-05 security boundaries, `22` controlled deferrals, and `H-001`–`H-016`.
