# Identity and Tenancy Model (Phase 02.1)

**Status:** `IMPLEMENTED_IN_PHASE_02_1` (schema & foundation persistence; OIDC/session/RBAC enforcement in `02.2`–`02.5`)  
**Migration Revision:** `010_platform_foundation`  
**ORM Module:** `backend/app/models/platform.py`

---

## 1. Entity Relationship Diagram

```mermaid
erDiagram
    users ||--o{ external_identities : "links"
    users ||--o{ organization_memberships : "belongs_to"
    organizations ||--o{ organization_memberships : "has_members"
    organizations ||--o{ projects : "owns"
    projects ||--o{ project_memberships : "has_members"
    organization_memberships ||--o{ project_memberships : "scopes_member_to_org"

    users {
        string id PK
        string status
        string display_name
        string email
        boolean email_verified
        datetime disabled_at
        string disabled_reason
        datetime created_at
        datetime updated_at
    }

    external_identities {
        string id PK
        string user_id FK
        string provider_name
        string issuer
        string subject
        string email_at_provider
        boolean email_verified_at_provider
        datetime created_at
        datetime updated_at
    }

    organizations {
        string id PK
        string name
        string slug UK
        string status
        string created_by_user_id FK
        datetime created_at
        datetime updated_at
    }

    organization_memberships {
        string id PK
        string organization_id FK
        string user_id FK
        string role_key
        string status
        datetime created_at
        datetime updated_at
    }

    projects {
        string id PK
        string organization_id FK
        string name
        string slug
        string status
        string created_by_user_id FK
        datetime created_at
        datetime updated_at
    }

    project_memberships {
        string id PK
        string organization_id FK
        string project_id FK
        string user_id FK
        string role_key
        string status
        datetime created_at
        datetime updated_at
    }
```

---

## 2. Database Entities, Constraints, and Trust Boundaries

### 2.1 `users` (`UserModel`)
- **Primary Key:** `id` (`VARCHAR(36)` UUID).
- **Lifecycle:** `status` constrained by `ck_users_status` to `('ACTIVE', 'DISABLED', 'SUSPENDED', 'PENDING')`; `disabled_at` and `disabled_reason` capture deactivation metadata.
- **Email Policy:** `email` is normalized lowercase and indexed (`ix_users_email`), **not** globally unique and **never** used alone to identify or auto-link accounts (`email_verified` defaults to `False`).

### 2.2 `external_identities` (`ExternalIdentityModel`)
- **Primary Key:** `id` (`VARCHAR(36)` UUID).
- **Foreign Key:** `user_id -> users.id` (`ON DELETE CASCADE`).
- **Uniqueness:** `uq_external_identities_issuer_subject` on `(issuer, subject)`.
- **Non-empty Check:** `ck_external_identities_nonempty` (`issuer <> '' AND subject <> '' AND provider_name <> ''`).
- **Trust Rule:** External logins resolve strictly by `(issuer, subject)`. Matching email addresses across providers never auto-merge internal users.

### 2.3 `organizations` (`OrganizationModel`)
- **Primary Key:** `id` (`VARCHAR(36)` UUID).
- **Uniqueness:** `ix_organizations_slug` (`UNIQUE` on lowercase `slug`).
- **Checks:** `ck_organizations_status` (`ACTIVE`, `SUSPENDED`, `ARCHIVED`), `ck_organizations_nonempty`.

### 2.4 `organization_memberships` (`OrganizationMembershipModel`)
- **Primary Key:** `id` (`VARCHAR(36)` UUID).
- **Foreign Keys:** `organization_id -> organizations.id` (`CASCADE`), `user_id -> users.id` (`CASCADE`).
- **Uniqueness:** `uq_org_memberships_org_user` on `(organization_id, user_id)` — prevents duplicate memberships and serves as the parent key for composite FK enforcement in `project_memberships`.
- **Checks:** `ck_org_memberships_status` (`ACTIVE`, `INVITED`, `SUSPENDED`, `REVOKED`), `ck_org_memberships_role_nonempty`.

### 2.5 `projects` (`ProjectModel`)
- **Primary Key:** `id` (`VARCHAR(36)` UUID).
- **Foreign Key:** `organization_id -> organizations.id` (`CASCADE`).
- **Uniqueness:** `uq_projects_org_slug` on `(organization_id, slug)` and `uq_projects_org_id` on `(organization_id, id)`.
- **Checks:** `ck_projects_status` (`ACTIVE`, `ARCHIVED`, `SUSPENDED`), `ck_projects_nonempty`.

### 2.6 `project_memberships` (`ProjectMembershipModel`)
- **Primary Key:** `id` (`VARCHAR(36)` UUID).
- **Uniqueness:** `uq_project_memberships_project_user` on `(project_id, user_id)`.
- **Composite Foreign Keys (Cross-Organization Integrity):**
  - `fk_project_memberships_org_project`: `(organization_id, project_id) -> projects(organization_id, id)` (`CASCADE`)
  - `fk_project_memberships_org_user`: `(organization_id, user_id) -> organization_memberships(organization_id, user_id)` (`CASCADE`)
- **Guarantee:** Neither application bugs nor direct SQL inserts can associate a user from Organization B with a project owned by Organization A, nor misattribute a project's `organization_id`.

---

## 3. Authentication & Authorization Interface Contracts

Defined in `backend/app/authorization/interfaces.py` for Phases `02.2`–`02.5`:
- `SessionReference(session_id, issued_at, expires_at, revoked)`
- `AuthenticatedPrincipal(user_id, principal_type, issuer, subject, session, is_active)` — derived solely from verified authentication, never caller-supplied headers/body.
- `OrganizationContext(organization_id, membership_id, role_key, membership_status)`
- `ProjectContext(organization_id, project_id, membership_id, role_key, membership_status)`
- `AuthorizationDecision(allowed, permission, reason, principal_id, organization_id, project_id, requires_execution_capability)`
- `ServicePrincipal(service_id, role_key, organization_id, scoped_project_ids)`
- `AgentCapabilityReference(agent_id, role_key, organization_id, project_id, allowed_permissions, execution_broker_required)`
