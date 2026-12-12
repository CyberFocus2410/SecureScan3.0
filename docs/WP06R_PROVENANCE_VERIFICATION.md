# WP-06R Provenance and Epistemic Non-Promotion Verification

**Reviewed Candidate:** `cdab73d6e63ebfa22c5a8a72867ec54b4eb1839e`  
**Reproduction Script:** `wp06r_independent_verify.py` (exit code `0`)

---

## 1. Epistemic Boundary Verification (Task 02)

### Verified Controls
- `ONTOLOGY_VERSION = "wp06.v1"` is defined in `backend/app/atlas/graph.py:45`.
- All 31 node types (`VALID_NODE_TYPES`) and canonical + backward-compatible legacy relation types (`VALID_RELATION_TYPES`) are validated on `AtlasNodeData` / `AtlasEdgeData`.
- Arbitrary untyped relation strings (`"ARBITRARY_CUSTOM_EDGE"`) and unknown node types (`"invented_node"`) are rejected by Pydantic `ValidationError`.
- Explicit `extractor="swarm_model"` or `metadata={"model_generated": True}` or `metadata={"is_inferred": True}` with `label=AtlasEdgeLabel.OBSERVED` are rejected.
- Database `CHECK` constraints (`ck_atlas_edges_label`, `ck_atlas_edges_provenance`) enforce valid labels and non-empty provenance at storage level.

### Demonstrated Epistemic Defects (`BLOCKER-02`)
1. **Heuristic Static Data-Flow Promoted to `OBSERVED` (`backend/app/atlas/intelligence.py:275, 297`)**:
   - Despite `docs/WP06_DATAFLOW_AND_TRUST_BOUNDARIES.md` stating that all static data-flow edges are strictly `label="inferred"`, `extract_bounded_static_dataflow()` emits `label=AtlasEdgeLabel.OBSERVED` for heuristic method-name matches (`seen.add(user_id)` -> `database:static_sink:add`, `print(user_id)` -> `data_asset:log_sink:print`).
2. **Modality Non-Promotion Bypass (`backend/app/atlas/graph.py:168-176, 243-295`)**:
   - `AtlasEdgeData` checks only a small hardcoded `_INFERENCE_EXTRACTORS` set and `is_inferred` / `model_generated` booleans.
   - Independently verified (`repro6_modality_promotion_bypass`): Passing `extractor="custom_heuristic_v2"` with `metadata={"modality": "inferred_static"}` and `label=AtlasEdgeLabel.OBSERVED` **succeeded** (`inferred_static_modality_accepted_as_OBSERVED: true`).
   - Required fix: Any `modality` of `inferred_static` (or extractor name containing `inferred`/`heuristic`/`model`/`llm`) MUST be rejected when `label == AtlasEdgeLabel.OBSERVED`.
3. **False `OBSERVED` Package Association (`backend/app/atlas/intelligence.py:468-474, 493`)**:
   - Substring matching (`dep_name in title_low`) attaches unrelated findings to dependencies with `label=AtlasEdgeLabel.OBSERVED` (`open-redirect` linked to `dep:re`).

---

## 2. Historical Revision Immutability Defect (`BLOCKER-01`)

- Direct calls to `persist_atlas_with_fence()` preserve `rev-v1` when `rev-v2` is persisted (`@rev:<revision>` node keys).
- **HOWEVER**, the actual production synthesis pipeline (`backend/app/workers/platform_synthesis.py:142-149`) bypasses `persist_atlas_with_fence()` and calls `idx_res.graph.persist_to_db(..., replace_existing=True, commit=False)`.
- Independently reproduced (`repro1_pipeline_fencing_and_immutability`):
  - After `rev-1` synthesis: `v1_nodes_before_v2 = 8`
  - After `rev-2` synthesis: `v1_nodes_after_v2 = 0`, `v2_nodes_after_v2 = 8`
  - **`historical_rev1_destroyed_by_production_synthesis: true`** — historical evidence and graph observations are deleted in production synthesis.
