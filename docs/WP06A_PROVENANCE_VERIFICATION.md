# WP-06A Epistemic Provenance and Static Data-Flow Verification

**Authoritative Paths:**
- `backend/app/atlas/graph.py:272-298`
- `backend/app/atlas/intelligence.py:44-345`

---

## 1. Root Causes Corrected (`BLOCKER-02`)

1. `AtlasEdgeData._enforce_epistemic_integrity()` previously checked only a small hardcoded `_INFERENCE_EXTRACTORS` set and `is_inferred`/`model_generated` booleans, allowing `metadata={"modality": "inferred_static"}` with `extractor="custom_heuristic_v2"` to pass as `AtlasEdgeLabel.OBSERVED`.
2. `extract_bounded_static_dataflow()` previously used unordered `ast.walk(fn)` and bare method-name matching (`add`, `print`, etc.), promoting pure in-memory `set.add(user_id)` and `print(user_id)` to `OBSERVED` `WRITES_TO` database and log edges.

---

## 2. Implemented Corrections

1. **Strict Epistemic Validation (`graph.py`)**:
   - Rejects `label == AtlasEdgeLabel.OBSERVED` whenever:
     - `metadata["modality"] == "inferred_static"`, OR
     - `extractor` is in `_INFERENCE_EXTRACTORS` or contains any of `("inferred", "heuristic", "model", "llm", "swarm", "dataflow")`, OR
     - `origin` in `("inferred", "model", "llm", "heuristic")`, OR
     - `is_inferred is True` or `model_generated is True`.
   - Rejects `modality == "runtime_observed"` with `label == OBSERVED` unless `runtime_evidence_verified is True` and `runtime_evidence_id` is non-empty.
2. **Statement-Ordered, Receiver-Validated Static Data-Flow (`intelligence.py`)**:
   - Replaces unordered `ast.walk(fn)` with `_iter_stmts_in_order(fn.body)` so sinks appearing *before* a tainted assignment are not falsely tainted.
   - Tracks in-memory container bindings (`set()`, `list()`, `dict()`, `tuple()`) and requires recognized database receivers (`db`, `session`, `cursor`, `conn`, `engine`, etc.) or logger receivers (`logger`, `logging`, `log`).
   - Labels ALL static data-flow edges strictly as `AtlasEdgeLabel.INFERRED` (`modality="inferred_static"`, `extractor="static_dataflow_inference"`).
   - Enforces cumulative byte cap (`max_total_bytes=8 MiB`) and wall-clock deadline.

---

## 3. Verified Evidence (`test_wp06a_blocker02_epistemic_non_promotion_and_static_dataflow_semantics`)

- Original WP-06R `repro6` (`custom_heuristic_v2` + `modality="inferred_static"` + `label=OBSERVED`) -> **REJECTED** (`ValueError`).
- Original WP-06R `repro2` (`seen = set(); seen.add(user_id); print(user_id)`) + sink-before-assignment -> **`observed_flows == 0`**, zero `database:*` or `log_sink:*` edges.
- Valid `db.execute(payload)` & `logger.info(payload)` -> **`observed_flows == 0`**, **`inferred_flows == 2`**, all labeled `AtlasEdgeLabel.INFERRED`.
