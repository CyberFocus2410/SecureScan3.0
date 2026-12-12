# WP-05 — Deterministic Tool Gateway Policy

**Modules:** `backend/app/swarm/gateway.py`, `backend/app/swarm/intelligence.py` (`execute_typed_swarm_tool`)

## 1. Mandatory Admission Pipeline
Every tool request passes 5 deterministic gates before execution:
1. **Authentication & RBAC:** Active `AuthenticatedPrincipal` + centralized `require_authorized(Permission.PROJECT_READ)` on `(organization_id, project_id)`.
2. **Cross-Tenant Argument Validation:** Rejects any tool argument whose `organization_id` or `project_id` differs from the authoritative execution scope (`CROSS_TENANT_ARGUMENT_DENIED`).
3. **Capability & Prohibited-Operation Gate:**
   - `execute_app_build`, `execute_app_runtime`, `execute_app_test` → `ExecutionPolicyViolationError("ISOLATION_UNAVAILABLE")` (`H-015`).
   - `shell_exec`, `host_terminal`, `arbitrary_http`, `raw_sql`, `filesystem_write`, `modify_policy`, `approve_remediation`, `github_push` → `ToolPermissionDeniedError("OPERATION_PROHIBITED")`.
4. **Agent Allowlist Gate:** Enforces `AGENT_PERMISSION_MATRIX` and role-exclusive tools (`propose_remediation_fixpack` restricted to `A22`; `generate_assurance_report` restricted to `A24`).
5. **Atomic Resource Budget Gate:** Calls `governor.reserve_tool_call()` atomically before returning data.

## 2. Allowed Narrow Typed Operations
- `read_assessment_evidence`
- `read_repository_context`
- `read_atlas_relationships`
- `read_capability_states`
- `read_engineering_diagnostics`
- `propose_remediation_fixpack` (`A22` only; `requires_human_approval=True`, `auto_apply=False`)
- `generate_assurance_report` (`A24` only)
