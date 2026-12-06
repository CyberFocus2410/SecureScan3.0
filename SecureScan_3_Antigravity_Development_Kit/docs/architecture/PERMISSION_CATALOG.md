# Permission Catalog (Phase 02.1)

**Implementation:** `backend/app/authorization/permissions.py`  
**Status:** Foundational contracts for Phase `02.4` RBAC engine (RBAC enforcement not yet active in HTTP routes).

---

## 1. Domain Permissions

| Permission Identifier | Scope | Description |
|---|---|---|
| `org:read` | Organization | View organization metadata and membership list |
| `org:admin` | Organization | Modify organization settings and lifecycle |
| `membership:manage` | Organization / Project | Invite, update role, suspend, or revoke memberships |
| `project:read` | Project | View project metadata |
| `project:admin` | Project | Create, archive, or configure projects |
| `repository:read` | Project | View registered repositories and metadata |
| `repository:ingest` | Project | Register or ingest repository sources (still gated by INV-01) |
| `assessment:read` | Project | View audit status, scanner runs, and findings |
| `assessment:execute` | Project | Request assessment execution (still gated by Phase 01/03 execution prerequisites) |
| `evidence:read` | Project | View persisted evidence items and SBOM components |
| `evidence:export` | Project | Export CycloneDX, SPDX, SARIF, or evidence bundles |
| `report:read` | Project | View and download generated reports |
| `remediation:propose` | Project | Propose remediation actions or patches |
| `remediation:approve` | Project | Human-only approval of remediation proposals |
| `credential:admin` | Organization / Project | Manage scoped credential/vault references |
| `integration:admin` | Organization / Project | Manage external integrations and webhooks |
| `audit_log:read` | Organization / Project | View security-sensitive audit logs |

---

## 2. Role-to-Permission Defaults (`ROLE_PERMISSION_CATALOG`)

| Role Key | Principal Type | Granted Permissions |
|---|---|---|
| `org_owner` | Human | All 17 domain permissions |
| `org_admin` | Human | `org:read`, `org:admin`, `membership:manage`, `project:read`, `project:admin`, `repository:read`, `repository:ingest`, `assessment:read`, `evidence:read`, `evidence:export`, `report:read`, `credential:admin`, `integration:admin`, `audit_log:read` |
| `security_engineer` | Human | Base read (`org:read`, `project:read`, `repository:read`, `assessment:read`, `evidence:read`, `report:read`) + `repository:ingest`, `assessment:execute`, `evidence:export`, `remediation:propose`, `remediation:approve` |
| `developer` | Human | Base read + `repository:ingest`, `remediation:propose` |
| `auditor` | Human | Base read + `evidence:export`, `audit_log:read` |
| `viewer` | Human | Base read (`org:read`, `project:read`, `repository:read`, `assessment:read`, `evidence:read`, `report:read`) |
| `service_worker` | Service | `project:read`, `repository:read`, `assessment:read`, `evidence:read` |
| `agent_restricted` | Agent | `project:read`, `repository:read`, `assessment:read`, `evidence:read`, `remediation:propose` |

---

## 3. Non-Negotiable Safeguards

1. **No Implicit Execution:** Holding `assessment:execute` or `repository:ingest` never bypasses Phase 01 `execution_capabilities()` denial (`INV-01`). Unavailable engines remain denied until their Phase 03/08 prerequisites are satisfied.
2. **Agent Separation:** `agent_restricted` never inherits `org:admin`, `membership:manage`, `credential:admin`, `integration:admin`, `remediation:approve`, or `assessment:execute`.
3. **Unknown Role Fail-Closed:** `permissions_for_role(unknown)` returns `frozenset()`.
