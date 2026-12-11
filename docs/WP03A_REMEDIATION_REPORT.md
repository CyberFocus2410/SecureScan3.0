# SecureScan 3.0 — WP-03A Consolidated Remediation Report

- **Branch:** `wo/wp03-functional-frontend`
- **Reviewed Application:** `803d0577065d51d5e00b95ec6e5c9dfc7e9b6385`
- **Independent Review Checkpoint:** `d0744336fec733f2f59b2adcc41a267fc6e34965` (`WP03_BLOCKED`)
- **Accepted WP-02 Checkpoint:** `a2b19e84db379a57639490bb7ea3f158834a3d30`
- **Disposition:** **`WP03A_READY_FOR_INDEPENDENT_CLOSURE`**

## 1. Remediated Blockers & Minors

1. **BLOCKER-01 CLOSED (CRITICAL — Bootstrap Privilege Escalation & Unauthorized Project Creation/Disclosure):**
   - Refactored `POST /api/v1/platform/workspace/bootstrap` in `backend/app/api/v1/workspace_views.py` to evaluate effective `Permission.PROJECT_READ` via the centralized `require_authorized()` engine (`_find_authorized_project`).
   - Active org membership alone never grants project access or discloses unauthorized projects; `viewer`/`auditor`/`developer` members can never create projects or escalate to `org_owner` inside third-party organizations.
   - When no authorized project exists, bootstrap provisions an isolated personal organization (`personal-<full_user_uuid>`, checking `created_by_user_id == principal.user_id` + active `org_owner` membership — never relying on slug alone) and safely falls back to a distinct hashed slug if an unrelated user occupies the primary slug.
2. **BLOCKER-02 CLOSED (HIGH — Concurrent Bootstrap Slug-Conflict 500):**
   - Wrapped personal organization, `org_owner` org membership, `Default Project`, and `org_owner` project membership creation inside a single `with db.begin_nested():` atomic savepoint.
   - Caught `(FoundationConflictError, IntegrityError)`, rolled back safely so both SQLite and PostgreSQL `READ COMMITTED` observe the concurrently committed row, verified ownership + `PROJECT_READ`, and returned `200 OK` (`created=False`). Verified under synchronized `threading.Barrier(2)` concurrency on both SQLite and disposable PostgreSQL 16 (`postgres:16.6-alpine`).
3. **BLOCKER-03 CLOSED (HIGH — Frontend Non-Tenant-Prefixed Cache Leakage):**
   - Introduced centralized `frontend/src/services/queryKeys.ts` (`tenantQueryKey(userId, orgId, projectId, resource, ...rest)` and `isTenantQueryKey()`).
   - Migrated all 6 previously leaking query families (`AtlasPage`, `MonitoringPage`, `ReleaseGatesPage` [2 keys], `RemediationPage`, `HistoricalEvidenceNotice`) to `tenantQueryKey(...)` and propagated React Query `AbortSignal` through all platform/audit API fetchers (`platformApi.ts`, `ApiIntelligencePage`, `CodeIntelligencePage`, `DatabasePage`, `FunctionalTestingPage`, `FinancialRiskPage`).
   - Updated `WorkspaceContext.tsx` to track `activeUserId` / `prevUserIdRef`, call `queryClient.cancelQueries()` + `queryClient.clear()` on logout / unauthenticated transition / user change, and reset `selectedEvidence` in `ReleaseGatesPage` on tenant switch.
4. **MINOR-01 & MINOR-02 CLOSED:**
   - Fixed the truncated base SHA typo in `docs/WP03_CANDIDATE_MANIFEST.md` line 4 (`a2b19e84db379a57639490bb7ea3f158834a3d30`).
   - Replaced `len(evs)` with `_compute_corroborating_evidence_count(evs)` in `backend/app/api/v1/workspace_views.py`, deduplicating across additional `EvidenceModel` rows and embedded `raw_data["corroborating_evidence"]` entries without double-counting.

## 2. Preserved Boundaries
- All 13 subsystem routes, tenant-scoped workspace read APIs, multi-file `evidence_digest` integrity, 105-tool capability taxonomy, 22 controlled deferrals, `H-013`, `H-014`, and inactive future engines (`E02`–`E05`, `E17`–`E21`, WP-05 adaptive Swarm) remain intact.
