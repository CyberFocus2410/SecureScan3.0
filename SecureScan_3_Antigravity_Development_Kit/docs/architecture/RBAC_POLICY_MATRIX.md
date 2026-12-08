# SecureScan 3.0 — RBAC Policy Matrix (Phase 02.4)

**Policy Revision:** `02.4`  
**Source of Truth:** `backend/app/authorization/permissions.py`

---

## 1. Role Classification

| Role Key | Principal Class | Scope | Notes |
|---|---|---|---|
| `org_owner` | Human | Organization | Full organization & project governance; final active owner cannot be demoted or revoked |
| `org_admin` | Human | Organization | Organization & project administration; cannot create/modify `org_owner` |
| `security_lead` | Human | Org / Project | Security triage, remediation approval, evidence export, assessment read |
| `developer` | Human | Org / Project | Repository ingest, remediation proposal, evidence/report read |
| `viewer` | Human | Org / Project | Read-only baseline (`org:read`, `project:read`, `repository:read`, `assessment:read`, `evidence:read`, `report:read`) |
| `service_account` | `SERVICE_PRINCIPAL` | Non-human | Automated read/ingest/report/assessment-read (`ASSESSMENT_EXECUTE` still gated by `INV-01`) |
| `agent_restricted` | `AGENT_PRINCIPAL` | Non-human | `evidence:read`, `remediation:propose` only; requires non-empty `ACTIVE` `delegator_user_id` and bounded by delegator effective permissions |

---

## 2. Permission Scope Classification

- **Organization-Scoped (`ORG_SCOPED_PERMISSIONS`):**
  `org:read`, `org:admin`, `membership:manage`, `credential:admin`, `integration:admin`
- **Organization Governance on Projects (`ORG_GOVERNANCE_PROJECT_PERMISSIONS`):**
  `project:read`, `project:admin` (when evaluated at org scope or without `project_id`)
- **Project Operational (`PROJECT_SCOPED_PERMISSIONS`):**
  `project:read`, `project:admin`, `repository:read`, `repository:ingest`, `assessment:read`, `assessment:execute`, `evidence:read`, `evidence:export`, `remediation:propose`, `remediation:approve`, `report:read`
- **Execution-Gated (`EXECUTION_GATED_PERMISSIONS`):**
  `assessment:execute` (denied while `execution_capabilities()` reports `UNAVAILABLE`)

---

## 3. Non-Propagation & Anti-Wildcard Rules

1. No role accepts wildcard permissions (`*`, `admin:*`) or uncatalogued permission strings.
2. Organization-level `org_owner` / `org_admin` membership does **not** confer project-level `evidence:read`, `repository:ingest`, `remediation:propose`, or `remediation:approve` without an explicit active `ProjectMembershipModel` on that project.
3. Non-human roles (`service_account`, `agent_restricted`) are rejected if assigned to a human `OrganizationMembershipModel` or `ProjectMembershipModel`.
