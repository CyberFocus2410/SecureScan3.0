# WP-06A Directional Blast-Radius and Revision Validation Verification

**Authoritative Paths:**
- `backend/app/atlas/intelligence.py:990-1180`
- `backend/app/api/v1/platform.py:807-835`

---

## 1. Root Causes Corrected (`MAJOR-01`)

1. `analyze_blast_radius()` previously expanded both `g.successors()` and `g.predecessors()` indiscriminately on every hop, causing `route:A -> file:shared.py <- route:B` to leak unrelated sibling `route:B` into `route:A`'s `potential_downstream_impact`.
2. `compare_revisions()` previously accepted arbitrary nonexistent revision strings and returned HTTP 200 with empty `added_nodes: []` / `removed_nodes: []`.

---

## 2. Implemented Corrections

1. **Strictly Directional Blast-Radius Traversal**:
   - **Downstream pass**: Follows ONLY `g.successors(curr)` without ever reversing via `predecessors`. Populates `direct_observed_associations` (1-hop observed downstream) and `potential_downstream_impact`.
   - **Upstream dependent pass**: Follows ONLY `g.predecessors(curr)` along dependency/invocation relations (`DEPENDS_ON`, `IMPORTS`, `CALLS`, `ROUTES_TO`, `READS_FROM`, `WRITES_TO`) without ever reversing via `successors`. Populates separate `upstream_dependents` list.
   - Preserves cycle safety, depth limits, `max_neighbors`, and `max_traversal_ms` timeout.
2. **Authoritative Revision Identifier Validation**:
   - `compare_revisions()` queries known revisions for `(organization_id, project_id)` across `AtlasNode.revision` and `AuditModel.commit_sha`.
   - Rejects empty revision strings (`ValueError` -> HTTP 400) and nonexistent/unauthorized revisions (`KeyError("ATLAS_REVISION_NOT_FOUND")` -> HTTP 404).

---

## 3. Verified Evidence (`test_wp06a_blocker04_major01_major02_populated_api_directional_blast_revisions_and_swarm`)

- `analyze_blast_radius(target_node_key="route:A")`: `route:B` is absent from both `potential_downstream_impact` and `direct_observed_associations`.
- `compare_revisions(base_revision="nonexistent-999", target_revision="also-888")`: raises `KeyError("ATLAS_REVISION_NOT_FOUND")`; `GET /api/v1/platform/atlas/compare` returns **HTTP 404**.
