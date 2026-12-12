# WP-06 Swarm Integration

**Authoritative Implementation:** `backend/app/swarm/intelligence.py` (`ALLOWED_TYPED_SWARM_OPERATIONS`, `execute_typed_swarm_tool`)

---

## 1. Read-Only Typed Atlas Operations

WP-06 adds five read-only, bounded, tenant-scoped Atlas operations to the Swarm Tool Gateway (`ALLOWED_TYPED_SWARM_OPERATIONS`):

1. `atlas_graph_summary`: Returns bounded node/edge counts, ontology version, epistemic label breakdown, and top components for the authorized project/revision.
2. `atlas_node_neighborhood`: Returns the bounded 1-hop (or `max_depth <= 2`) neighborhood around a specific `node_id`.
3. `atlas_defensive_risk_paths`: Returns bounded `POTENTIAL_PATH` sequences (`exploitability_confirmed=False`) from public ingress to sensitive sinks.
4. `atlas_blast_radius`: Returns bounded upstream/downstream impact sets for a specific `node_id`.
5. `atlas_compare_revisions`: Returns bounded structural deltas between two persisted revisions (`rev_a`, `rev_b`).

---

## 2. Preserved WP-05 Governance Boundaries

- **Read-Only**: None of the Swarm Atlas operations can create, update, delete, or promote `AtlasNode` or `AtlasEdge` records.
- **Authoritative Tenant Scope**: `organization_id` and `project_id` come strictly from the Swarm execution context — model arguments cannot override tenant scope or access another tenant's graph.
- **Redacted & Bounded**: Every response is redacted via `redact_payload()` and capped by `AtlasGraphBudgets` before entering model context.
- **No Epistemic Promotion**: Model conclusions referencing Atlas data remain subject to WP-05 A23 layered verification and cannot promote `inferred` edges to `observed`.
