# WP-06A Immutable Revision-Scoped Graph Persistence

**Authoritative Paths:**
- `backend/app/workers/platform_synthesis.py:115-167`
- `backend/app/atlas/intelligence.py:545-670`

---

## 1. Root Cause Corrected (`BLOCKER-01` Part 1)

In WP-06, `materialize_platform_3_0_artifacts()` called `idx_res.graph.persist_to_db(..., replace_existing=True, commit=False)`. Because `replace_existing=True` deleted all prior `AtlasEdge` and `AtlasNode` rows for the repository/project, assessing `rev-2` wiped out all `rev-1` nodes (`8 -> 0`).

---

## 2. Implemented Solution

1. Removed `persist_to_db(..., replace_existing=True)` from `materialize_platform_3_0_artifacts()`.
2. Wired `materialize_platform_3_0_artifacts()` directly to `persist_atlas_with_fence(..., revision=rev, assessment_id=audit.id, lease_check=_authoritative_atlas_lease_check, commit=False)`.
3. Each node is persisted with an immutable revision-scoped key (`<base_key>@rev:<revision>`) while storing `canonical_resource_id` and `assessment_id` in redacted `metadata_json`.
4. Existing completed revision nodes are never deleted or overwritten when newer revisions are assessed.

---

## 3. Verified Evidence

- `test_wp06a_blocker01_production_synthesis_preserves_historical_revisions_and_enforces_fencing`:
  - `rev-1` persisted via `materialize_platform_3_0_artifacts()` -> `v1_before > 0`
  - `rev-2` persisted via `materialize_platform_3_0_artifacts()` -> `v1_after == v1_before` (zero historical deletion) and `v2_after > 0`
  - Both revisions remain independently queryable and comparable via `compare_revisions()`.
