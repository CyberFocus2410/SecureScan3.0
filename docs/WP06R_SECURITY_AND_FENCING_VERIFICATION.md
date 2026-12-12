# WP-06R Security and Execution Fencing Verification

**Reviewed Candidate:** `cdab73d6e63ebfa22c5a8a72867ec54b4eb1839e`  
**Reproduction Script:** `wp06r_independent_verify.py` (exit code `0`)

---

## 1. Transactional Persistence & Execution Lease Fencing (Task 13 — `BLOCKER-01`)

### Demonstrated Defect
1. **Production Pipeline Bypasses Fenced Persistence (`backend/app/workers/platform_synthesis.py:142-149` & `backend/app/workers/audit_worker.py:1067-1085`)**:
   - `materialize_platform_3_0_artifacts()` does NOT accept an `ExecutionContext` or lease fence and does NOT call `persist_atlas_with_fence()`.
   - Instead it calls `idx_res.graph.persist_to_db(..., replace_existing=True, commit=False)`, which has zero lease ownership validation and wipes prior revisions.
   - `audit_worker.py:1067` invokes `materialize_platform_3_0_artifacts()` without passing the active `lease_mgr`/`sched_job`/`lease` or asserting `_assert_valid_lease_fence()` before Atlas persistence.
2. **Permissive Production Default on `persist_atlas_with_fence()` (`backend/app/atlas/intelligence.py:554, 564, 655`)**:
   - `lease_check: Callable[[], bool] | None = None` permits callers to omit lease verification entirely (`persist_atlas_with_fence_allows_omitted_lease_check: true`).
   - Required fix: Production Atlas persistence must require an authoritative lease validation handle (bound to DB lease state / `ExecutionContext`) rather than an optional callback defaulting to `None`, and `platform_synthesis.py` + `audit_worker.py` must invoke it with immutable revision-scoped persistence (`replace_existing=False`).

---

## 2. Tenant Isolation, RBAC, and Export Redaction (Tasks 15 & 17)

### Verified Controls
- **Default-Deny Authentication:** All 6 new `/api/v1/platform/atlas/*` routes reject unauthenticated callers (`401`) in `test_route_inventory_default_deny.py` and live HTTP verification.
- **Cross-Tenant Denial:** Tenant B is denied (`403`/`404` / `AuthorizationDeniedError`) on Tenant A summary, neighborhood, risk paths, blast radius, compare, export, and Swarm Tool Gateway Atlas operations (`swarm_cross_tenant_denied: true`).
- **Export Secret Redaction:** Independently verified (`repro5_swarm_and_export_redaction`): synthetic PostgreSQL URI password (`SuperSecretPass123`) and GitHub token (`ghp_1234567890abcdefghijklmnopqrstuvwxyz`) are both redacted from `/api/v1/platform/atlas/export` (`export_redacts_db_password: true`, `export_redacts_ghp_token: true`).

### Demonstrated Defect (`BLOCKER-04`)
- `GET /api/v1/platform/atlas` (`backend/app/api/v1/platform.py:684, 693, 696`) crashes with **HTTP 500 `AttributeError`** whenever any `AtlasNode` or `AtlasEdge` exists (`n.node_id` instead of `n.id`, `e.edge_id` instead of `e.id`, `e.relationship` instead of `e.relation_type`).

---

## 3. Swarm Tool Gateway Atlas Integration (Task 16 — `MAJOR-02`)

### Verified Controls
- Arbitrary mutation operations (e.g., `atlas_mutate_node`) are rejected with `OPERATION_PROHIBITED`.
- Cross-tenant arguments (`organization_id`/`project_id` mismatch) and unauthorized principals are denied.
- Resource governor `reserve_tool_call()` is called before execution.

### Demonstrated Defect (`MAJOR-02`)
- `backend/app/swarm/intelligence.py:433-511` registers 5 `atlas_*` operations in `ALLOWED_TYPED_SWARM_OPERATIONS`, but:
  1. Enforces **no agent-specific allowlist** for any of the 5 `atlas_*` operations (reproduced: `A24` was admitted to call `atlas_graph_summary`, `a24_allowed_unrestricted_atlas_graph_summary: true`, even though `AGENT_PERMISSION_MATRIX` scopes graph queries to specific roles).
  2. Enforces **no execution-ownership / lease check** on `execute_typed_swarm_tool()` dispatch.
