# Independent QA Review — Post-Completion Hardening Pass (`AUDIT_HARDENING.md`)

**Reviewer:** Independent QA Reviewer (adversarial review per `AGENTS.md` and `autonomy/RUN_PROTOCOL.md` §6)  
**Date:** 2026-12-08  
**Scope:** Reopened WOs (`06`, `11`, `12`, `13`, `14`, `15`, `16`, `17`, `F1`, `F2`, `F3`) across AUDIT 1–5  
**Verdict:** **APPROVED** (0 Blockers, 0 Majors, 3 Minors)

---

## 1. Test Execution Evidence (Executed Independently)

All targeted pytest suites were executed with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `PYTHONPATH=backend`, and `-W error` using `.venv\Scripts\python.exe`:

1. **Audit 1, 3, & 4 Targeted Suite:**
   ```powershell
   $env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; $env:PYTHONPATH="backend"; .venv\Scripts\python.exe -m pytest backend/tests/integration/test_audit1_persistence.py backend/tests/security/test_zero_active_engines_all_entrypoints.py backend/tests/security/test_audit4_reattack.py -W error -v
   ```
   - **Result:** `11 passed in 5.47s` (0 warnings, 0 failures, 0 skips).
2. **Compliance Policy Pack Suite (`-m compliance`):**
   ```powershell
   $env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; $env:PYTHONPATH="backend"; .venv\Scripts\python.exe -m pytest -m compliance -W error -v
   ```
   - **Result:** `7 passed, 888 deselected in 5.92s` (0 warnings, 0 failures).
3. **Alembic Head Check (from `backend/`):**
   ```powershell
   Push-Location backend; ..\.venv\Scripts\alembic.exe heads; Pop-Location
   ```
   - **Result:** Single head `017_audit1_persistence_tables (head)`.

---

## 2. Area-by-Area Verification

### AUDIT 1 — Persistence (`WO-06`, `WO-12`, `WO-13`, `WO-14`, `WO-15`, `WO-16`)
- **Models & Migration (`backend/app/models/persistence.py`, `backend/migrations/versions/017_audit1_persistence_tables.py`):** Verified all 8 tables (`swarm_tasks`, `swarm_approvals`, `risk_scenarios`, `remediation_proposals`, `monitoring_enrollments`, `monitoring_alerts`, `release_gate_decisions`, `platform_settings`) carry composite `ForeignKeyConstraint(["project_id", "organization_id"], ["projects.id", "projects.organization_id"], ondelete="RESTRICT")`.
- **Anti-Self-Approval DB Constraints:** Verified `ck_swarm_approvals_no_self` (`approver_user_id IS NULL OR approver_user_id <> proposer_agent_id`) on `swarm_approvals` and `ck_remediation_proposals_no_self_approval` on `remediation_proposals`.
- **API & Cross-Tenant Isolation (`backend/app/api/v1/platform.py`, `backend/tests/integration/test_audit1_persistence.py`):** Verified `_authorize_project_read` enforces `AuthorizationDeniedError -> HTTP 404` across tenant-scoped endpoints, and `test_audit1_persistence_survives_new_session_and_isolates_tenants` confirms persistence across sessions and `404` cross-tenant isolation.
- **Migration Honesty (`planning/AUDIT_PERSISTENCE.md`, `HANDOFF.md` `H-010`):** SQLite `empty -> head -> base -> head` is verified; PostgreSQL 16 parity is honestly marked **NOT RUN** due to local Docker Desktop daemon unavailability.

### AUDIT 2 — Frontend (`WO-16`)
- **25-Page Playwright & Axe Suite (`frontend/e2e/zz-audit-frontend-25pages.spec.ts`, `frontend/playwright.config.ts`, `planning/AUDIT_FRONTEND.md`):** Verified all 25 Master Plan §25 pages are covered with OIDC login, workspace org/project creation, navigation, API status checks, and `@axe-core/playwright` serious/critical violation checks.
- **Compliance Citation Honesty (`frontend/src/pages/Platform/CompliancePage.tsx`):** Verified UI displays `verification_status` (`verified` vs `unverified - legal review required`) for both DPDP commencement phases and global frameworks, alongside the mandatory penalty caveat and legal disclaimer.

### AUDIT 3 — Baseline & Metrics Honesty + 0 Active Engines (`WO-06`, `WO-15`, `WO-17`, `WO-F2`)
- **Zero Active Engines (`backend/tests/security/test_zero_active_engines_all_entrypoints.py`):** Verified `EngineRegistry` has 24 engines with `0` `ACTIVE`, `execution_capabilities()` reports `UNAVAILABLE` for `static`, `dynamic`, `runtime_database`, `IsolatedExecutionRunner` denies all 24 engines, and CLI/Sentinel/Remediation fail closed.
- **Swarm Gateway `engine_id` Fix (`backend/app/swarm/gateway.py:557-581`):** Verified `ToolPermissionGateway.execute_tool` now enforces `engine_registry.require_active(request.engine_id)` and `execution_capabilities()` whenever `request.engine_id is not None` or `request.tool_name == "request_engine_check"` (closing `ISS-011`).
- **Metrics Honesty (`planning/BASELINE.md`, `docs/lab_benchmark.md`, `RELEASE_CANDIDATE.md`):** Verified all internal recall/precision/dedup metrics are explicitly labeled `fixture-measured, not independently benchmarked`.

### AUDIT 4 — Security Re-attack & Dependencies (`WO-16`, `WO-17`, `WO-F1`)
- **Re-attack Suite (`backend/tests/security/test_audit4_reattack.py`):** Verified OIDC `alg=none`/`HS256` rejection, production SSRF blocking (`127.0.0.1`, `169.254.169.254`, `[::1]`), 401/404/403 enforcement across `/api/v1/platform/*` and `/api/v1/platform/exports`, prompt-injection control-key rejection, zip-slip/path-traversal blocking, canary secret redaction, and DB anti-self-approval constraint enforcement.
- **Issue Ledger (`planning/ISSUES.md`):** Confirmed **0 Open Critical/High** issues (`ISS-001` accepted in `HANDOFF.md` `H-001`; `ISS-002`..`ISS-003`, `ISS-005`..`ISS-012` fixed; only `ISS-004` Low remains open).
- **Dependencies (`backend/requirements.txt`, `frontend/package.json`):** Verified upgraded runtime packages (`fastapi==0.165.2`, `starlette==1.10.0`, `anyio==4.16.0`, `weasyprint==70.0`, `pytest==9.0.3`, `react-router-dom@^7.18.7`, `@axe-core/playwright@^4.14.1`, `@playwright/test@^1.65.2`).

### AUDIT 5 — Legal Citations & Licenses (`WO-11`, `WO-17`, `WO-F3`)
- **Signed Policy Packs (`policies/dpdp_india_v1.json`, `policies/global_frameworks_v1.json`, `policies/manifest.json`):** Verified SHA-256 and canonical SHA-256 integrity, versioned authoritative citations, `CERT-In` marked `verified` while unverified global frameworks are marked `unverified - legal review required`, and 7/7 compliance tests passing with `-W error`.
- **Licenses & Handoff (`docs/TOOL_LICENSES.md`, `HANDOFF.md`):** Verified external CLI/AGPL/GPL tools (`TruffleHog`, `Hadolint`, `k6`, `Semgrep`) and excluded IP (`CyberRiskIQ` in `H-007`) are accurately documented alongside human gates `H-001..H-010`.

---

## 3. Findings Classification

### Blockers
- None.

### Majors
- None.

### Minors (Non-blocking; track in `planning/DEBT.md`)
1. **Minor-1 (`backend/app/api/v1/platform.py:525`):** `get_platform_compliance` calls `date.fromisoformat(as_of)` without catching `ValueError`; a malformed `as_of` query parameter will return HTTP 500 instead of HTTP 422.
2. **Minor-2 (`frontend/e2e/zz-audit-frontend-25pages.spec.ts:19,32-34,37,137`):** `AxeBuilder` disables `color-contrast` across the 25-page sweep, and the `PAGES` table probes `/api/v1/platform/overview` or `/api/v1/organizations` for `Atlas`, `Remediation`, `Monitoring`, `Release Gates`, and `Settings` rather than their org/project-scoped sub-endpoints (though `/api/v1/platform/atlas` 404 is tested separately in the spec and all 6 persisted endpoints are tested in `test_audit1_persistence.py` and `test_audit4_reattack.py`).
3. **Minor-3 (`planning/AUDIT_PERSISTENCE.md:24`, `HANDOFF.md` `H-010`):** PostgreSQL 16 migration parity and backup/restore drill remain unverified locally due to Docker Desktop daemon unavailability (appropriately parked in `HANDOFF.md` `H-010`).

---

## 4. Final Sign-Off

- **Verdict:** **APPROVED**
- **Signed:** Independent QA Reviewer (`2026-12-08`)
