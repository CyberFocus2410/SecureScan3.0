# SecureScan 3.0 — Tenant-Scoped Query Contract (Phase 02.5)

**Source of Truth:** `backend/app/authorization/resource_isolation.py`

---

1. **Pre-Retrieval SQL Filtering (`authorized_project_scopes` + `apply_tenant_scope_filter`):**
   - Computes authoritative `(organization_id, project_id)` tuples from `ProjectMembershipModel` joined with `OrganizationMembershipModel`, `OrganizationModel`, `ProjectModel`, and `UserModel` (`status == "ACTIVE"`), plus DB session validation.
   - Any `SQLAlchemyError` fails closed (`[]`).
   - Queries apply `model.organization_id.isnot(None)`, `model.project_id.isnot(None)`, and `tuple_(model.organization_id, model.project_id).in_(scopes)` **before** `.all()`, `.count()`, search (`?q=`), pagination, or dashboard aggregation.
2. **Non-Disclosing Lookups:**
   - Unauthorized or cross-tenant individual resource lookups, mixed-tenant `/compare` requests, and unassigned historical lookups by authenticated users return `404` (`not_found_on_deny=True`).
3. **No Unbounded Permission Caching:**
   - Membership and user/session status are resolved authoritatively from the database on each request.
