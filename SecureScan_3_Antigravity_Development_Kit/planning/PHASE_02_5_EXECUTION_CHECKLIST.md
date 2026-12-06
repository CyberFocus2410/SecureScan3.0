# Phase 02.5 Execution Checklist

**Milestone:** `02.5 — Tenant and Project Isolation`  
**Status:** `IMPLEMENTATION_READY_FOR_REVIEW`  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `eea6636d4e704ebf54b27667c81bf0748215d08d`  
**Starting Migration Head:** `013_authorization_foundation`  
**Last Updated:** `2026-12-06`

---

- [x] **TASK 00:** Verify prerequisites (`eea6636d4e704ebf54b27667c81bf0748215d08d`, clean tree, `013_authorization_foundation`, Python 3.11.9, `pip check` exit `0`)
- [x] **TASK 01:** Load specs, inspect backend models/routes/services/workers, and create tracking checklist
- [x] **TASK 02:** Inventory all resource access paths (models, endpoints, services, workers, CLI/exports)
- [x] **TASK 03:** Implement authoritative resource ownership (models + composite FK integrity)
- [x] **TASK 04:** Implement safe legacy ownership transition (verified session capability + explicit authorized claim + audit provenance + lock/concurrency safety)
- [x] **TASK 05:** Integrate centralized authorization (`authorize()` / `require_authorized()`) across API & direct services
- [x] **TASK 06:** Enforce tenant-scoped queries (lists, detail, pagination, counts, search, dashboard, bulk, exports)
- [x] **TASK 07:** Protect evidence, SBOM, DPDP, and report artifacts
- [x] **TASK 08:** Protect worker and background-job context (`audit_worker.py` + job-to-resource ownership)
- [x] **TASK 09:** Implement migration `014_resource_tenant_isolation` (SQLite + PostgreSQL 16, atomic upgrade, safe downgrade)
- [x] **TASK 10:** Implement comprehensive tracked isolation tests
- [x] **TASK 11:** Preserve existing security invariants (`INV-01..03`, `FR-04..05`, 22 deferrals)
- [x] **TASK 12:** Execute full verification (isolation tests, RBAC/session/OIDC/evidence/SBOM/DPDP, SQLite+PG16 migrations, safe suite, hygiene)
- [x] **TASK 13:** Produce all Phase 02.5 deliverables and candidate manifest
