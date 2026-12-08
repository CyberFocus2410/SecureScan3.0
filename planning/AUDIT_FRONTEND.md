# AUDIT 2 — Frontend Reality Check (`planning/AUDIT_FRONTEND.md`)

**Audit Date:** 2026-12-08  
**Scope:** All 25 Master Plan §25 pages (`frontend/src/App.tsx`, `frontend/src/pages/Platform/*`, `frontend/src/pages/*`), `frontend/e2e/zz-audit-frontend-25pages.spec.ts`, and `frontend/e2e/wo16-platform.spec.ts`.

## Findings & Remediation
- **Original Gap:** Only 2 Playwright tests existed (`phase026.spec.ts` and `wo16-platform.spec.ts`), running `axe-core` on only 3 pages and omitting per-page API/auth/accessibility verification across all 25 pages. Also, several `/api/v1/platform/*` endpoints returned hardcoded empty lists (`items=[]`, `enrolled_targets=[]`, `findings=[]`) instead of querying persisted tenant tables, and `CompliancePage.tsx` did not display citation `verification_status`.
- **Fix:** Wired `/api/v1/platform/*` to `017` DB tables, updated `CompliancePage.tsx` to display `verification_status` (`verified` vs `unverified - legal review required`), and added per-page Playwright + `@axe-core/playwright` + authorization tests in `frontend/e2e/zz-audit-frontend-25pages.spec.ts` (26 Playwright tests covering all 25 pages + authz).

## 25-Page Verification Table

| Page | Endpoint | Test | Status |
|---|---|---|---|
| Home (`/`) | `GET /api/v1/health`, `GET /api/v1/audits` | `zz-audit-frontend-25pages.spec.ts` (`Page [Home]`) + `phase026.spec.ts` | PASS |
| Workspace (`/workspace`) | `GET /api/v1/organizations`, `POST /api/v1/organizations` | `zz-audit-frontend-25pages.spec.ts` (`Page [Workspace]`) | PASS |
| Applications (`/applications`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Applications]`) | PASS |
| Assessments (`/assessments`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Assessments]`) | PASS |
| AI Swarm (`/swarm`) | `GET /api/v1/platform/swarm` | `zz-audit-frontend-25pages.spec.ts` (`Page [AI Swarm]`) | PASS |
| Atlas (`/atlas`) | `GET /api/v1/platform/atlas` | `zz-audit-frontend-25pages.spec.ts` (`Page [Atlas]`) | PASS |
| Code Intel (`/code-intelligence`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Code Intel]`) | PASS |
| Security Hub (`/security`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Security Hub]`) | PASS |
| Dependencies (`/dependencies`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Dependencies]`) | PASS |
| Credentials (`/credentials`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Credentials]`) | PASS |
| Functional (`/functional-testing`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Functional]`) | PASS |
| API Intel (`/api-intelligence`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [API Intel]`) | PASS |
| Database (`/database`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Database]`) | PASS |
| Performance (`/performance`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Performance]`) | PASS |
| Infrastructure (`/infrastructure`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Infrastructure]`) | PASS |
| AI Security (`/ai-security`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [AI Security]`) | PASS |
| Compliance (`/compliance`) | `GET /api/v1/platform/compliance` | `zz-audit-frontend-25pages.spec.ts` (`Page [Compliance]`) | PASS |
| Financial Risk (`/financial-risk`) | `GET /api/v1/platform/financial-risk` | `zz-audit-frontend-25pages.spec.ts` (`Page [Financial Risk]`) | PASS |
| Remediation (`/remediation`) | `GET /api/v1/platform/remediation/approvals` | `zz-audit-frontend-25pages.spec.ts` (`Page [Remediation]`) | PASS |
| Monitoring (`/monitoring`) | `GET /api/v1/platform/monitoring` | `zz-audit-frontend-25pages.spec.ts` (`Page [Monitoring]`) | PASS |
| Release Gates (`/release-gates`) | `GET /api/v1/platform/release-gates` | `zz-audit-frontend-25pages.spec.ts` (`Page [Release Gates]`) | PASS |
| Reports (`/reports`) | `POST /api/v1/platform/exports` | `zz-audit-frontend-25pages.spec.ts` (`Page [Reports]`) | PASS |
| Integrations (`/integrations`) | `GET /api/v1/platform/overview`, `GET /api/v1/platform/engines` | `zz-audit-frontend-25pages.spec.ts` (`Page [Integrations]`) | PASS |
| Settings (`/settings`) | `GET /api/v1/organizations`, `GET/PUT /api/v1/platform/settings` | `zz-audit-frontend-25pages.spec.ts` (`Page [Settings]`) | PASS |
| Tool Health (`/admin/tools`) | `GET /api/v1/admin/tools` | `zz-audit-frontend-25pages.spec.ts` (`Page [Tool Health]`) | PASS |
