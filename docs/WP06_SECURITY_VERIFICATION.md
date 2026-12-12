# WP-06 Security Verification

**Scope:** Tenant isolation, default-deny authorization, epistemic integrity, lease fencing, secret redaction, resource governance, and Swarm read-only boundaries for WP-06 Atlas Intelligence.

---

## 1. Verified Security Controls

| Control | Verification Method | Result |
|---|---|---|
| **Default-Deny Authentication** | `test_route_inventory_default_deny.py::test_every_non_public_route_denies_unauthenticated` against all 6 new `/api/v1/platform/atlas/*` routes | PASS (`401` unauthenticated) |
| **Explicit `PROJECT_READ` RBAC & Tenant Isolation** | `test_wp06_atlas_intelligence.py` + `test_atlas_queries.py` cross-tenant tests (Tenant B denied on Tenant A project/node/revision) | PASS |
| **CSRF Enforcement on Mutating Routes** | `test_route_inventory_default_deny.py::test_authenticated_mutating_routes_require_csrf` | PASS |
| **Epistemic Non-Promotion** | Pydantic validation in `AtlasEdgeData` + DB `CHECK` constraints (`test_atlas_db_check_constraints_reject_invalid_label_and_empty_provenance`) | PASS |
| **No Arbitrary Code Execution on Untrusted Repos** | `test_atlas_intelligence.py::test_malicious_repo_cannot_execute_or_exfiltrate_or_escape` (AST/regex static parsing only; symlinks & traversal rejected) | PASS |
| **Lease-Fenced Persistence** | `persist_atlas_with_fence()` rejects stale/revoked lease with `AtlasLeaseFencingError` and zero DB writes | PASS |
| **Secret Redaction at Parser & Read Boundaries** | `redact_payload()` applied on node/edge creation, finding association, Swarm outputs, and `/api/v1/platform/atlas/export` | PASS |
| **Resource Exhaustion / DoS Bounds** | `AtlasGraphBudgets` enforced on file count, file size, node/edge caps, traversal depth, visited nodes, and API pagination | PASS |
| **Swarm Read-Only Boundary** | `execute_typed_swarm_tool()` exposes only 5 read-only Atlas queries bound to authoritative `organization_id`/`project_id`; no write/mutation operations exposed | PASS |
| **No Claimed Exploitability** | `analyze_defensive_risk_paths()` always sets `classification="POTENTIAL_PATH"` and `exploitability_confirmed=False` | PASS |

---

## 2. Preserved Prior Work-Package Boundaries

- **WP-01**: Offline scanner sandbox (`--network=none`) and fail-closed execution policy untouched.
- **WP-02**: Capability classifications (`7 VERIFIED`, `59 OPERATIONAL`, `13 BLOCKED`, `10 CREDENTIALS_REQUIRED`, `8 CONFIGURATION_REQUIRED`, `8 READINESS_ONLY`) untouched.
- **WP-03**: Workspace bootstrap authorization and frontend cache isolation untouched (`WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`).
- **WP-04**: E03–E05 remain `IMPLEMENTED_RESTRICTED` (`H-015`).
- **WP-05**: Swarm execution lease fencing (`019_swarm_execution_leases`) and A23 layered verification untouched.
