# WP-06A Swarm Atlas Tool Gateway Authorization Verification

**Authoritative Path:** `backend/app/swarm/intelligence.py:385-555, 1568-1745`

---

## 1. Root Cause Corrected (`MAJOR-02`)

In WP-06, `execute_typed_swarm_tool()` added 5 `atlas_*` operations to `ALLOWED_TYPED_SWARM_OPERATIONS` without enforcing `AGENT_PERMISSION_MATRIX` per-agent tool allowlists (allowing `A24` to invoke `atlas_graph_summary`) and without requiring active persisted Swarm execution lease ownership.

---

## 2. Implemented Corrections

1. **Per-Agent `AGENT_PERMISSION_MATRIX` Enforcement**:
   - All 5 `atlas_*` operations (`atlas_graph_summary`, `atlas_node_neighborhood`, `atlas_defensive_risk_paths`, `atlas_blast_radius`, `atlas_compare_revisions`) require `"query_atlas_graph" in AGENT_PERMISSION_MATRIX[agent_id].allowed_tools`.
   - Authorized agents (e.g., `A02`, `A03`, `A09`, `A21`) are permitted; unauthorized agents (e.g., `A24`, `A22`, `A23`, `A10`) are denied with `ToolPermissionDeniedError("AGENT_ALLOWLIST_DENIED")`.
2. **Mandatory Active Swarm Execution Ownership**:
   - All 5 `atlas_*` operations require an active persisted `SwarmExecutionLeaseHandle` validated via `SwarmFencedPersistence.assert_active_lease(db, lease_handle)` (with tenant/project scope match) or an active run `lease_check`.
   - Missing leases are denied (`SWARM_LEASE_REQUIRED`); revoked/expired/cancelled leases are denied (`SWARM_LEASE_REVOKED`).
   - All 4 production `execute_typed_swarm_tool()` calls in `plan_and_execute_swarm_run()` pass `lease_check=_assert_lease`.

---

## 3. Verified Evidence (`test_wp06a_blocker04_major01_major02_populated_api_directional_blast_revisions_and_swarm`)

- `A24` invoking `atlas_graph_summary` with valid lease -> **DENIED** (`AGENT_ALLOWLIST_DENIED`).
- `A02` invoking `atlas_graph_summary` without lease -> **DENIED** (`SWARM_LEASE_REQUIRED`).
- `A02` invoking `atlas_graph_summary` with active persisted lease -> **ADMITTED** (`admitted=True`).
- After `SwarmFencedPersistence.atomic_cancel_run(...)`, `A02` invoking `atlas_graph_summary` with the same handle -> **DENIED** (`SWARM_LEASE_REVOKED`).
- All 6 WP-05B fencing & factual verification tests continue to pass (`-W error`).
