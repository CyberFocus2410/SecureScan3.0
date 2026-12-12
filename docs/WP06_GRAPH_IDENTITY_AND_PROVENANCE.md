# WP-06 Graph Identity and Provenance

**Authoritative Implementation:** `backend/app/atlas/graph.py`, `backend/app/atlas/intelligence.py`, `backend/app/models/atlas.py`

---

## 1. Authoritative Ownership & Revision Scoping

Every persisted `AtlasNode` and `AtlasEdge` row is strictly bound to:
- `organization_id` (tenant FK)
- `project_id` (project FK)
- `repository_id` (repository FK)
- `revision` (immutable source revision identifier)

To guarantee that historical revision snapshots are never overwritten when a new revision is indexed, WP-06 supports revision-scoped storage keys (`<canonical_node_key>@rev:<revision>`) while recording `canonical_resource_id` and `ontology_version: "wp06.v1"` in `metadata_json`.

---

## 2. Mandatory Edge Provenance

Every `AtlasEdgeData` instance requires non-empty provenance fields:
- `source_file`: Repository-relative path (never absolute host paths or escaped symlinks).
- `line_range`: Explicit line or span (e.g., `"12-18"` or `"42"`).
- `extractor`: Deterministic extractor identifier (e.g., `"python_ast_dataflow"`, `"trust_boundary_discovery"`, `"finding_associator"`).
- `revision`: Source revision SHA or identifier.
- `digest`: SHA-256 hex digest of the evidenced snippet or canonical payload.

Database `CHECK` constraints (`ck_atlas_edges_label`, `ck_atlas_edges_provenance`) enforce valid epistemic labels and non-empty provenance at the storage layer in addition to Pydantic validation.

---

## 3. Epistemic Non-Promotion Invariant

`AtlasEdgeData` enforces via model validation:
1. If `extractor` indicates inference or model origin (e.g., contains `inferred`, `heuristic`, `model`, `llm`, `swarm`), `label` CANNOT be `observed`.
2. If `metadata_json` indicates `observation_modality == "inferred_static"` or `inferred == True` or `model_generated == True`, `label` CANNOT be `observed`.
3. `AtlasGraph.to_dict()` and API serializers preserve the exact `label` without ever upgrading `inferred` or `not_verified` edges.

---

## 4. Secret Redaction at the Parser and Read Boundaries

All node/edge metadata and exported payloads pass through `redact_payload()` / `redact_evidence_text()` (`[REDACTED:<type>]`) before persistence and again at read/export boundaries, ensuring raw credentials, tokens, or connection strings never leak into graph storage, Swarm context, or UI exports.
