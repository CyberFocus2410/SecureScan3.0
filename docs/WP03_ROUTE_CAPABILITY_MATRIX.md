# SecureScan 3.0 — WP-03 Route Capability Matrix

All 13 previously static `DomainSubsystemPage` routes have been replaced with live, tenant-scoped React pages in `frontend/src/App.tsx`. Zero `<DomainSubsystemPage` routes remain mounted (enforced by `frontend/tests/wp03-subsystems.test.tsx`).

| Route | Component | Backing API(s) | WP-03 Classification | Truthful Capability / Restriction Notes |
|---|---|---|---|---|
| `/login` | `LoginPage` | `GET /api/v1/auth/providers` | Fully Functional | Public route; hides protected navigation; shows actual provider availability |
| `/auth/callback`, `/auth/callback/:provider` | `OidcCallbackPage` | `POST /api/v1/auth/oidc/callback` | Fully Functional | Validates state/nonce/PKCE/iss; redirects only to safe relative paths |
| `/` | `HomePage` | `GET /api/v1/health`, `POST /api/v1/audits` | Fully Functional | Shows real execution readiness (`READY` vs `UNAVAILABLE`); workspace onboarding via `WorkspaceBar` |
| `/workspace`, `/settings` | `WorkspacePage` | `/api/v1/organizations*`, `/projects*` | Fully Functional | Org/project creation, RBAC memberships, audit logs |
| `/sessions` | `SessionsPage` | `GET/DELETE /api/v1/auth/sessions` | Fully Functional | Active session listing and revocation |
| `/applications` | `ApplicationsPage` | `GET /api/v1/platform/workspace/applications` | Fully Functional | Real `RepositoryModel`, `TargetModel`, latest audit status, and execution capabilities |
| `/assessments` | `AssessmentsPage` | `GET /api/v1/platform/workspace/assessments` | Fully Functional | Paginated `AuditModel` runs, intensity tier, `intensity_coverage` omissions, `ScannerRunModel` receipts |
| `/code-intelligence` | `CodeIntelligencePage` | `GET /api/v1/platform/workspace/findings` | Fully Functional | SAST/code-quality findings with native + normalized severity and evidence provenance |
| `/security` | `SecurityHubPage` | `GET /api/v1/platform/workspace/findings` | Fully Functional | Consolidated deduplicated vulnerability ledger with search, severity/category filters, digest, corroboration |
| `/dependencies` | `DependenciesPage` | `GET /api/v1/platform/workspace/dependencies` | Fully Functional (Offline Intel Gated) | Real `SbomComponentModel` rows + live `list_offline_intel_status()` (surfaces `H-014` cleanly) |
| `/credentials` | `CredentialsPage` | `GET /api/v1/platform/workspace/findings?category=secrets` | Fully Functional | Redacted secret findings (`[REDACTED:<type>]`); explicitly notes no live provider validation |
| `/functional-testing` | `FunctionalTestingPage` | `GET /api/v1/platform/engines` | Configuration Restricted (WP-04/Future) | Truthfully surfaces `E02`–`E05` as `UNAVAILABLE` / not active; zero fabricated test runs |
| `/api-intelligence` | `ApiIntelligencePage` | `GET /api/v1/platform/workspace/findings?category=api_security`, `/platform/atlas` | Fully Functional (DAST Gated) | Static API/BOLA findings + Atlas API nodes; notes live DAST requires target verification + `DAST_ENABLED` |
| `/database` | `DatabasePage` | `GET /api/v1/platform/workspace/findings?category=database`, `/platform/atlas` | Fully Functional (Runtime DB Gated) | Static schema/SQL findings + Atlas DB nodes; notes read-only runtime probing requires `RUNTIME_DB_ENABLED` |
| `/performance` | `PerformancePage` | `GET /api/v1/platform/workspace/performance` | Partially Functional (E17–E21 Restricted) | Real `ScannerRunModel` execution durations explicitly separated from unavailable customer Core Web Vitals (`E17`–`E21`) |
| `/infrastructure` | `InfrastructurePage` | `GET /api/v1/platform/workspace/findings?category=iac` | Fully Functional (Cloud CSPM Gated) | Target repo IaC/container/CI findings; live cloud CSPM tools accurately labeled `CREDENTIALS_REQUIRED` / `BLOCKED` |
| `/ai-security` | `AiSecurityPage` | `GET /api/v1/platform/workspace/findings?category=ai_security` | Fully Functional (Live Red-Team Gated) | Static LLM/AI code findings; live model probing (`promptfoo`, `garak`) labeled `CREDENTIALS_REQUIRED` |
| `/integrations` | `IntegrationsPage` | `GET /api/v1/platform/workspace/integrations` | Fully Functional | Real auth providers, GitHub PR write gate (`H-008`), offline intel (`H-014`), cloud/AI status; zero env secrets exposed |
| `/swarm` | `SwarmPage` | `GET /api/v1/platform/swarm` | Partially Functional (WP-05 Deferred) | A01–A24 governance registry + persisted `SwarmTaskModel` rows labeled `deterministic mock`; adaptive LLM orchestration deferred to WP-05 |
| `/atlas` | `AtlasPage` | `GET /api/v1/platform/atlas` | Fully Functional | Persisted tenant-scoped `AtlasNode`/`AtlasEdge` graph |
| `/compliance` | `CompliancePage` | `GET /api/v1/platform/compliance` | Fully Functional | DPDP Act 2023 commencement schedule & legal caveats |
| `/financial-risk` | `FinancialRiskPage` | `GET /api/v1/platform/financial-risk` | Fully Functional | Statutory ceiling disclosures (never summed as predicted fines) |
| `/remediation` | `RemediationPage` | `GET /api/v1/platform/remediation/approvals` | Fully Functional | Human-gated remediation proposals and approval ledger |
| `/monitoring` | `MonitoringPage` | `GET /api/v1/platform/monitoring` | Fully Functional | Persisted monitoring enrollments and alerts |
| `/release-gates` | `ReleaseGatesPage` | `GET /api/v1/platform/release-gates` | Fully Functional | Persisted release gate evaluation decisions |
| `/reports` | `ReportsCenterPage` | `POST /api/v1/platform/exports` | Fully Functional | SARIF / CycloneDX / SPDX / JSON / PDF export center |
| `/findings/:findingId` | `FindingDetailPage` | `GET /api/v1/findings/:id` | Fully Functional | Displays redacted snippet, full SHA-256 `evidence_digest`, `native_severity`, `source_revision`, `scanner_execution_ref`, corroboration, Fix Pack |
| `/admin/tools` | `ToolHealthPage` | `GET /api/v1/tools/health` | Fully Functional | 105-tool multi-dimensional capability classification |
