# WP-06 Revision Intelligence

**Authoritative Implementation:** `backend/app/atlas/intelligence.py` (`persist_atlas_with_fence`, `compare_revisions`)

---

## 1. Immutable Revision Snapshots

Historical Atlas snapshots are preserved immutably:
- Persisting revision `rev_b` for a repository does NOT overwrite or delete nodes/edges persisted under `rev_a`.
- Revision-scoped keys (`<canonical_node_key>@rev:<revision>`) allow multiple revisions of the same repository to coexist cleanly in `atlas_nodes` and `atlas_edges` without requiring destructive migrations.
- `metadata_json["canonical_resource_id"]` preserves stable logical identity across revisions so identical components can be matched deterministically during diffing.

---

## 2. Transactional Lease-Fenced Persistence (`persist_atlas_with_fence`)

Before writing any revision snapshot:
1. `persist_atlas_with_fence()` invokes the authoritative `lease_validator` (consistent with WP-01/WP-04/WP-05 execution lease fencing).
2. If the lease is missing, expired, or revoked, persistence raises `AtlasLeaseFencingError` and performs zero writes.
3. All node and edge inserts execute inside a single transactional unit so partial failed writes roll back cleanly.

---

## 3. Revision Comparison (`compare_revisions`)

`compare_revisions(db, org_id, project_id, rev_a, rev_b, repository_id=...)` compares two persisted revisions within the same authorized tenant and project and returns:
- `added_nodes` / `removed_nodes` (matched by `canonical_resource_id`)
- `added_edges` / `removed_edges`
- `added_routes` / `removed_routes`
- `added_dependencies` / `removed_dependencies`
- `trust_boundary_changes`
- `summary_counts` and `truncated` flag under `AtlasGraphBudgets`.

Cross-tenant revision comparisons are denied at the query boundary.
