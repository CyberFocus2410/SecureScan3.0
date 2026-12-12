# WP-06 Risk Path and Impact Analysis

**Authoritative Implementation:** `backend/app/atlas/intelligence.py` (`analyze_defensive_risk_paths`, `analyze_blast_radius`)

---

## 1. Defensive Risk-Path Analysis (`analyze_defensive_risk_paths`)

`analyze_defensive_risk_paths()` enumerates bounded candidate architectural paths from externally reachable entry points (`route`, `api_endpoint`, `boundary:public_ingress`) to sensitive sinks (`db_table`, `database`, `personal_data`, `external_service`, `security_finding`, `auth_boundary`).

### Mandatory Defensive Labeling
Every returned path explicitly declares:
- `classification: "POTENTIAL_PATH"`
- `exploitability_confirmed: False`
- `contains_inferred_edges: bool` (true whenever any hop has `label != "observed"`)
- `hop_count: int`
- `nodes: list[...]` and `edges: list[...]` with exact epistemic labels and provenance

Atlas NEVER claims exploitability, weaponization, or confirmed runtime compromise.

### Cycle Safety & Resource Bounds
Path enumeration uses bounded simple-path traversal (`max_depth`, `max_paths`, `max_visited_nodes`, `max_edges`) so cyclic graphs (e.g., mutual imports or circular service dependencies) terminate deterministically and report `truncated: true` when budgets are hit.

---

## 2. Blast-Radius Analysis (`analyze_blast_radius`)

`analyze_blast_radius(db, org_id, project_id, node_id, ...)` computes the bounded upstream (dependents) and downstream (dependencies/sinks) impact sets around any authorized `AtlasNode`:
- Cycle-safe BFS with explicit `visited` tracking.
- Bounded by `max_depth` (default `3`, capped at `AtlasGraphBudgets.max_traversal_depth`), `max_nodes` (default `100`), and `max_edges` (default `250`).
- Returns affected routes, findings, trust boundaries, upstream/downstream node lists, and a `truncated` indicator.
- Strictly scoped to the authenticated tenant (`organization_id`, `project_id`); cross-tenant node IDs return HTTP 404 / empty denial without leaking existence.
