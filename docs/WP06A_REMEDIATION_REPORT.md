# WP-06A Consolidated Atlas Remediation Report

**Work Package:** WP-06A — Consolidated Atlas Graph Integrity, Persistence and Security Remediation  
**Branch:** `wo/wp06-advanced-atlas-intelligence`  
**Reviewed WP-06 Candidate:** `cdab73d6e63ebfa22c5a8a72867ec54b4eb1839e`  
**WP-06R Review Checkpoint:** `0304327d17ea84ea45d26fe89031359ef4db288c`  
**Accepted WP-05BR Checkpoint:** `33298643e74bc2e4b4a0196b2f98529f33eee3f3`  
**Alembic Head:** `019_swarm_execution_leases` (unchanged)  
**Disposition:** `WP06A_READY_FOR_INDEPENDENT_CLOSURE`

---

## 1. Summary of All 6 Remediated WP-06R Defects

| Defect ID | Severity | Root Cause | Remediation Applied | Verification |
|---|---|---|---|---|
| `BLOCKER-01` | Blocker | `platform_synthesis.py:142` bypassed `persist_atlas_with_fence()` and called `persist_to_db(..., replace_existing=True)` destroying `rev-1` (`8 -> 0`), and `persist_atlas_with_fence()` allowed `lease_check=None` | Wired `audit_worker.py` -> `platform_synthesis.py` -> `persist_atlas_with_fence(..., commit=False)` with mandatory authoritative lease validation and immutable revision-scoped storage (`@rev:<revision>`); removed permissive `lease_check=None` default | `test_wp06a_blocker01_production_synthesis_preserves_historical_revisions_and_enforces_fencing` PASSED (`rev-1` preserved `8 -> 8`, stale & omitted leases rejected with `ATLAS_LEASE_FENCING_VIOLATION`) |
| `BLOCKER-02` | Blocker | `extract_bounded_static_dataflow()` promoted heuristic `.add()`/`print()` matches to `OBSERVED` DB/log edges; `AtlasEdgeData` accepted `modality="inferred_static"` as `OBSERVED` | Enforced strict epistemic non-promotion in `AtlasEdgeData` (rejecting `inferred_static`, heuristic/model/dataflow extractors, and unverified `runtime_observed` as `OBSERVED`); rewrote `extract_bounded_static_dataflow()` with statement-ordered AST walk, recognized DB/logger receiver checks, in-memory container exclusion, and strict `INFERRED` labeling | `test_wp06a_blocker02_epistemic_non_promotion_and_static_dataflow_semantics` PASSED (`set.add(user_id)`/`print(user_id)` produce 0 DB/log edges; `observed_flows == 0`; `custom_heuristic_v2` rejected) |
| `BLOCKER-03` | Blocker | `correlate_graph_findings()` correlated unrelated same-file findings (`F401` line 1 + `generic-api-key` line 450); `associate_findings_to_graph()` substring-matched `dep:re` into `"open-redirect"` as `OBSERVED` | Required factual correspondence (same revision, line proximity `<= 5`, compatible category/rule family) in `correlate_graph_findings()`; restricted dependency matching to SCA findings with exact normalized package identity | `test_wp06a_blocker03_factual_corroboration_and_structured_sca_dependency_matching` PASSED (`app/big.py` not correlated; `open-redirect` not linked to `dep:re`; legitimate `app/sql.py` pair & `requests` SCA match verified) |
| `BLOCKER-04` | Blocker | `GET /api/v1/platform/atlas` (`platform.py:684,693,696`) crashed with HTTP 500 `AttributeError` (`n.node_id`, `e.edge_id`, `e.relationship`) on every populated project | Fixed ORM serialization to `n.id`, `e.id`, `e.relation_type` | Populated `GET /api/v1/platform/atlas` HTTP 200 verified in unit test + Playwright `1.65.2` Chromium (`alphaLoaded=true`, `betaLoaded=true`, `http500Count=0`, `pageErrors=[]`, `consoleErrors=[]`) |
| `MAJOR-01` | Major | `analyze_blast_radius()` leaked upstream sibling `route:B` into `route:A` downstream impact; `compare_revisions()` returned HTTP 200 empty diff on nonexistent revisions | Separated strictly directional downstream (`successors`) vs upstream dependent (`predecessors` along dependency/invocation relations) traversals; validated both revisions exist in authorized scope (`KeyError` -> HTTP 404) | `test_wp06a_blocker04_major01_major02_populated_api_directional_blast_revisions_and_swarm` PASSED (`route:B` excluded; nonexistent revisions return 404) |
| `MAJOR-02` | Major | Swarm Tool Gateway `atlas_*` ops lacked `AGENT_PERMISSION_MATRIX` per-agent allowlist (`A24` admitted) and active Swarm execution lease check | Enforced `"query_atlas_graph" in AGENT_PERMISSION_MATRIX[agent_id].allowed_tools` (rejecting `A24`) and mandatory `SwarmFencedPersistence.assert_active_lease(db, lease_handle)` (rejecting missing/revoked/cancelled leases) | `test_wp06a_blocker04_major01_major02_populated_api_directional_blast_revisions_and_swarm` PASSED (`A24` denied `AGENT_ALLOWLIST_DENIED`, missing lease `SWARM_LEASE_REQUIRED`, cancelled run `SWARM_LEASE_REVOKED`) |

---

## 2. Preserved Standing Boundaries

- All `22` controlled deferrals preserved intact.
- All `H-001` through `H-016` human-required items preserved intact (E03–E05 restricted under `H-015`, live LLM inference restricted under `H-016`).
- Existing 105-tool taxonomy and all 24 agent identities preserved intact.
- Zero warnings (`-W error` clean).
