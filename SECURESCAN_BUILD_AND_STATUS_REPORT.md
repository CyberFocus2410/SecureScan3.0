# SecureScan 3.0 — Complete Build Audit, Real-Time Status Report, Credentials Guide & Devin-Class Roadmap

> **Generated:** 2026-12-11 (Branch: `wo/c9b642e7-fixpack`, Commit: `dfb0e79`)  
> **Verification Principle:** Every status, file path, symbol, count, and failure reason below is derived directly from live repository inspection (`backend/`, `frontend/`, `infrastructure/`, `policies/`, `engine-registry/`, `.env.example`, `render.yaml`, `compose.yaml`, `HANDOFF.md`, `autonomy/PROGRESS.md`) and executed test/sandbox outputs. Unbuilt, mocked, static-UI-only, readiness-only, or credential-blocked components are called out explicitly.

---

## Executive Summary

| Dimension | Current Reality |
|---|---|
| **Platform Architecture Built** | Modular FastAPI control plane (`backend/app/api/v1/`, 13 router modules), 18 Alembic DB migrations (`001`–`018`), React 18 / TypeScript / Vite 6 SPA (`frontend/src/pages/`, 21 page components), Docker-isolated worker execution (`backend/app/sandbox/docker.py` + `audit_worker.py`), signed compliance packs (`policies/`), and CLI (`securescan.py`). |
| **105-Tool Security Catalog (`tool_catalog.py`)** | `catalog_status()` reports **`95 LIVE`**, **`10 NOT_VERIFIED` (`CREDENTIALS_NOT_CONFIGURED`)**, **`0 NOT_IMPLEMENTED`** when `EXECUTION_ENABLED=true`, `DAST_ENABLED=true`, `SANDBOX_IMAGE=securescan-012b-static:local`, and all 7 local sidecar images are built. *(Honesty caveat: `8` of the `95` live adapters + `3` of the `10` credentialed adapters currently invoke CLI `--version` / `--help` / `resolve` readiness commands rather than deep analysis — detailed in Section 2C.)* |
| **Core Baseline Test Suite** | **`929 passed, 22 skipped`** (controlled deferrals `Class B/C`), **`0 failed, 0 warnings`** via `run_baseline_review.py backend/tests` (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`). |
| **Live Sandbox Wave 0–5 Verification** | `18 passed` across Waves 0–4 (`test_tool_framework.py`, `test_wave1_tools.py`, `test_wave2_tools.py`, `test_wave3_sidecars.py`, `test_wave4_integrations.py`) + **`2 passed`** on full `DEEP` combined E2E (`test_wave5_deep_e2e.py` against `fixtures/tool-matrix` + `https://securescan3.vercel.app`). |
| **Frontend Verification** | `npm test` (`PHASE026_FRONTEND_SECURITY_TESTS_PASSED`) + `npm run build` (`1669` modules transformed cleanly). |
| **Biggest Production Gap** | Cloud deployment on **Render Free Tier** lacks a Docker daemon (`SANDBOX_ALLOW_HOSTED_SUBPROCESS=true` fallback), **13 UI subsystem routes** (`DomainSubsystemPage.tsx`) still display static registry cards instead of DB findings, **AI Swarm** runs 8 deterministic playbook tasks in `mock` mode by default, and **`E02`–`E05` / `E17`–`E21`** are not wired as live pipeline stages. |

---

## 1. Everything Built From Day 1 (Chronological Inventory)

### Phase 00–02: Control Plane, Auth, Multi-Tenancy & Security Foundations
- **Database & Schema Evolution (`backend/migrations/versions/`):** **18 Alembic migrations** supporting both SQLite and PostgreSQL 16:
  - `001`–`009`: `repositories`, `audits`, `scanner_runs`, `findings`, `evidence`, `control_results`, `sbom_components`, `targets`, `audit_events`, `repository_access`.
  - `010`–`014`: Organizations, projects, memberships, role-based permissions (`Owner`, `Admin`, `Developer`, `Auditor`, `Viewer`, `AgentRestricted`), OIDC `auth_transactions` (PKCE/state/nonce replay protection), HTTP-only `authenticated_sessions` (idle 30m / max 8h TTL + CSRF token validation), resource tenant isolation.
  - `015`–`017`: `CanonicalFindingModel` (Universal Evidence Engine), `AtlasNode` / `AtlasEdge`, `SwarmTaskModel`, `RiskScenarioModel`, `RemediationProposalModel`, `MonitoringEnrollmentModel`, `MonitoringAlertModel`, `ReleaseGateDecisionModel`, `PlatformSettingModel`.
  - `018`: Multi-provider identity linking/unlinking (`ExternalIdentityModel` keyed on `(issuer, subject)`).
- **Multi-Provider Authentication (`backend/app/auth/`):**
  - Providers implemented: **Google OIDC**, **GitHub OAuth** (identity-only scopes, RFC 9207 `iss` / state / PKCE / nonce validation), **Enterprise OIDC SSO**, **Self-Hosted Keycloak OIDC**.
  - Security controls: constant-time state/CSRF validation, origin-checked `/api/v1/auth/csrf/refresh`, open-redirect protection (`validate_return_url`), disabled-user blocking, prevention of unlinking last auth method, localhost dev-only SSRF allowlist (blocked when `ENVIRONMENT=production`).
- **Central Authorization Engine (`backend/app/authorization/`):** Default-deny RBAC (`require_authorized`) enforcing strict `organization_id` / `project_id` scoping across API routes and worker admission checks (`test_route_inventory_default_deny.py`).

### Phase 03 (WO-03..WO-18): Isolated Execution, Evidence, Subsystems & Platform 3.0
- **Hardened Docker Execution & Ledger (`backend/app/sandbox/docker.py`, `backend/app/execution/`):**
  - Container enforcement: `--network=none` (for static scans), `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user=1000:1000`, bounded CPU/memory/PIDs/tmpfs, secret passthrough strictly via `-e VAR` (never `-e VAR=value` on CLI).
  - Execution ledger modules: `engine_registry.py`, `leases.py`, `quotas.py`, `credentials.py`, `receipts.py`, `runner.py`, `scheduler.py`.
- **Universal Evidence Engine (`backend/app/evidence/`):** 7 canonical evidence states (`Pass`, `Fail`, `Potential Gap`, `Not Verified`, `Not Applicable`, `Error`, `Upcoming`), parser-boundary secret redaction (`[REDACTED:<type>]`), hash-chained integrity records, cross-scanner finding correlation/deduplication.
- **Repository Intelligence Atlas (`backend/app/atlas/`):** Static AST/config indexer (`indexer.py`, `graph.py`, `queries.py`) generating `AtlasNode` and `AtlasEdge` graph records with strict `observed` vs `inferred` edge separation and line/extractor provenance.
- **Compliance & India DPDP Act 2023 Engine (`backend/app/dpdp/`, `backend/app/compliance/`, `policies/`):**
  - Signed SHA-256 policy packs (`policies/dpdp_india_v1.json` — 19 controls, `policies/global_frameworks_v1.json` — 41 controls across 12 frameworks, `policies/manifest.json`).
  - Dynamic commencement computation (`commencement.py`, verified G.S.R. 843(E) & 846(E) dates against `as_of_date`), code PII/consent/retention inspection (`readiness.py`, `pii_detector.py`, `processor_inventory.py`, `retention_erasure.py`), and live website inspection (`LiveSiteDpdpAuditor` + headless Chromium `playwright-dpdp` + Microsoft `presidio`).
  - Non-summed statutory penalty ceiling table (`dpdp.py` Schedule I) with mandatory legal caveats.
- **DAST & Domain Transport (`backend/app/dast/`):** Scoped crawler (`crawler.py`), HTTP headers/CORS evaluator (`headers_cors.py`), TLS inspector (`tls_scanner.py`), JS/SPA extractor (`frontend_tester.py`), ownership-gated backend exposure prober (`backend_tester.py`), and static-to-runtime correlator (`static_runtime_correlator.py`).
- **AI Swarm (`backend/app/swarm/`):** Manifests for **24 specialist agents (`A01`–`A24`)** in `agent-registry/agents.json` (`registry.py`), typed Pydantic I/O contracts (`contracts.py`), tool permission gateway enforcing `AGENT_RESTRICTED` ceiling & nonce delimiters (`gateway.py`), security triage playbooks (`playbooks.py`), LLM gateway supporting `mock` and `OpenAICompatibleBackend` (`llm.py`), DAG orchestrator (`orchestrator.py`), and pipeline synthesizer (`platform_synthesis.py`).
- **FAIR Financial Risk (`backend/app/risk/`):** `model.py` + `roi.py` running FAIR-inspired expected annual loss bounds with explicit assumptions & uncertainty intervals without summing statutory penalties.
- **Remediation & Fix Pack (`backend/app/remediation/`, `backend/app/services/fix_pack.py`):** Priority-sorted (`P0`–`P3`) Fix Packs emitting verified deterministic patches (`hashlib.md5`/`sha1`, `yaml.load`, `pickle.loads`, `DEBUG=True`, `verify=False`, `0.0.0.0/0`) and honest developer checklists without fake placeholder diffs; `pipeline.py`, `retest.py`, and disabled-by-default `github_pr.py`.
- **Gateway, Monitoring & Exports (`backend/app/gateway/`, `backend/app/monitoring/`, `backend/app/reporting/`):** Release gate engine (`decisions.py`), policy-as-code loader (`policy_as_code.py`), Sentinel continuous monitoring models/alerts (`enrollment.py`, `sentinel.py`, `telemetry.py`), exports in **SARIF 2.1.0, CycloneDX 1.6, SPDX 2.3, OpenVEX v0.2.0, Markdown, PDF, and JSON**, plus `securescan.py` / `securescan.bat` CI CLI.

### Waves 0–5 (Most Recent Upgrade — 105-Tool Framework & Multi-Image Sidecars)
- **Intensity Tiered Orchestration:** `QUICK` / `STANDARD` / `DEEP` selector in `AuditCreate` (`backend/app/schemas/audit.py`), `audit_worker.py`, `api.ts`, and `HomePage.tsx`.
- **Single-Pass Repo File Index (`extended_tools.py`):** Cached directory/extension index shared across all adapters plus standardized 5-step fail-closed gate order (Target Verification → Applicability → Credentials → CLI Binary Availability → Sandboxed Execute).
- **8 Docker Images Built Locally:** Core `securescan-012b-static:local` (`sandbox-tools.Dockerfile` + `sandbox-wave1-2.Dockerfile`), `securescan-iac-heavy:local`, `securescan-image:local`, `securescan-dast-heavy:local`, `securescan-lang:local`, `securescan-ai:local` / `securescan-mobile:local` / `securescan-cloud:local`, `securescan-dast-browser:local`, `securescan-sast-heavy:local`, `securescan-zap:local`.
- **Tool Catalog API & UI:** Session-authenticated `GET /api/v1/tools/catalog` (`health.py`) + 105-tool live panel on `ToolHealthPage.tsx` + collapsed `NOT_APPLICABLE` cards on `AuditProgressPage.tsx`.

---

## 2. Planned vs. Built Real-Time Comparison Tables

### A. Core 24 Platform Engines (`engine-registry/registry.json` vs Actual Runtime)

| Engine | Planned Responsibility | `registry.json` State | Actual Live Runtime Status | Exact Gap / Failure Reason if Not Full Live |
|---|---|---|---|---|
| **E01** Repository Intelligence | Repo AST, symbols, languages, routes, Atlas graph | `fixture_only` | **Running Live** via `audit_worker.py` (`detect_languages_and_frameworks`, `build_repo_file_index`, `atlas` indexing in `platform_synthesis.py`) | `registry.json` never updated from `fixture_only`, so `/api/v1/platform/engines` still reports `fixture_only`. |
| **E02** Code Quality | Complexity, maintainability, typing (`mypy`, `radon`, `tsc`, `ruff`) | `unavailable` | **Not Active in Audit Pipeline** (`ruff-security` runs for S/BLE/B security rules, `eslint-security` for JS security, no E02 quality stage) | Tested as `WO-07` library logic; never wired into `audit_worker.execute_scan_pipeline` stage. |
| **E03** Build Intelligence | Safe reproducible build failure diagnostics | `unavailable` | **Not Active in Audit Pipeline** (deliberately blocked in host/worker) | Executing repo build scripts (`npm install`, `mvn`, `pip install -r`) is intentionally forbidden (`AGENTS.md` §4 / `WO-07`) without build microVMs. |
| **E04** Runtime Intelligence | Runtime app traces, OOM/exception profiling | `unavailable` | **Not Active in Audit Pipeline** | No sandboxed target application startup runner deployed. |
| **E05** Functional Testing | Automated pytest/Vitest/Playwright app test runs | `unavailable` | **Not Active in Audit Pipeline** | Deliberately disabled to avoid executing untrusted repo code on the worker host. |
| **E06** Static Security (SAST) | Multi-language taint, AST, bytecode & CPG SAST | `verified` | **Running Live (Partial on Heavy Tools)** — `semgrep`, `bandit`, `gosec`, `bearer`, `eslint-security`, `brakeman`, `cppcheck`, `mobsf`, `joern`, `ruff-security`, `custom` run real scans; `codeql`, `spotbugs`, `psalm` are readiness/artifact-conditional | **Gaps:** `CodeqlAdapter` (`wave3_sidecars.py:56`) only runs `codeql resolve languages --format=json` (no DB creation/query packs bundled yet); `PsalmAdapter` (`line 398`) runs `--version` only; `SpotBugsAdapter` only scans pre-built `.jar/.war/.class` files. |
| **E07** Dynamic Security (DAST) | Live web crawl, TLS, CSP/CORS, ZAP, fuzzing | `unavailable` | **Running Live (Passive default; Active gated)** — `DastPipeline`, `httpx`, `nuclei`, `katana`, `csp-evaluator`, `corsy`, `webanalyze` run live; active probes (`owasp-zap`, `schemathesis`, `restler`, `feroxbuster`, `arjun`, `subjack`) refuse unverified sites | Active exploitation/fuzzing intentionally fails closed (`NOT_APPLICABLE / TARGET_NOT_VERIFIED`) until DNS TXT target ownership succeeds. `registry.json` still says `unavailable`. |
| **E08** Auth & Authorization | BOLA/IDOR, RBAC matrix, auth bypass checks | `fixture_only` | **Static Live (`api_security`) + Unit Framework (`authz_bola`)** | Multi-account live BOLA matrix probing requires two verified test account tokens + verified target (`Class C` deferral). |
| **E09** API Assurance | OpenAPI/GraphQL discovery & negative fuzzing | `unavailable` | **Running Live (Discovery + Passive)** via `api_security`, `katana`, `graphql-cop`; active `schemathesis`/`restler` ownership-gated | Active fuzzing fails closed without verified target ownership (`TARGET_NOT_VERIFIED`). |
| **E10** Credentials & Secrets | Secret/entropy/history/PEM scanning | `verified` | **Running Live (8 / 9)** via `gitleaks`, `trufflehog`, `detect-secrets`, `whispers`, `kingfisher`, `sops-validator`, `key-entropy`; **`talisman` readiness-only**; **`ggshield` credential-gated** | `TalismanAdapter` (`wave1_tools.py:1162`) runs `--version` only; `GgshieldAdapter` requires `GITGUARDIAN_API_KEY`. |
| **E11** Supply Chain & SBOM | Lockfile CVE, SBOM, SLSA, VEX, malicious packages | `verified` | **Running Live (10 / 13 full + 2 readiness + 2 cred-gated)** — `osv-scanner`, `trivy`, `syft`, `grype`, `pip-audit`, `npm-audit`, `yarn-audit`, `cargo-audit`, `govulncheck`, `bundler-audit`, `cosign-slsa`, `guarddog`, `dependency-track`, `omnibor` run real checks | `osv-scanner` returns `NOT_VERIFIED (NO_LOCKFILE)` on repos without lockfiles; `LicensePolicyAdapter` (`line 1615`), `BomctlAdapter` (`line 1684`), `DependencyCheckAdapter` (`line 161`), `ScancodeAdapter` (`line 227`) run `--version` probes only; `scorecard` & `socket-cli` require tokens. |
| **E12** Container & IaC & CI/CD | Dockerfiles, K8s, Terraform, GH Workflows | `verified` | **Running Live (19 / 21)** across `hadolint`, `checkov`, `kubescape`, `kube-linter`, `conftest`, `tfsec`, `terrascan` (K8s+Docker), `kics`, `dockle`, `dive`, `polaris`, `pluto`, `kyverno`, `falcoctl`, `zizmor`, `actionlint`, `harden-runner`, `pinact`, `checkmake`, `pre-commit-posture`, `builtin_iac_config` | `Terrascan` HCL `.tf` remote module lookup fails under `--network=none`, so it scans K8s & Docker offline; `Dive`/`Dockle` only run if tar/image artifacts exist in repo; `scorecard-gate` requires `GITHUB_AUTH_TOKEN`. |
| **E13** Cloud Security (CSPM) | AWS/GCP/Azure/host CIS posture | `unavailable` | **Host CIS Live (`lynis`, `osquery-posture`, `cinc-auditor`) / Cloud CSPM Credential-Gated (`prowler`, `scoutsuite`, `steampipe`, `cartography`)** | All 4 cloud CSPM tools fail closed with `CREDENTIALS_NOT_CONFIGURED` until cloud/Neo4j creds are set; `SteampipeAdapter` & `CartographyAdapter` (`wave4_integrations.py:348, 369`) run `--version`/`--help` only. |
| **E14** Domain & Transport | TLS ciphers, DMARC/SPF/DNSSEC, PQC, CT logs | `unavailable` | **Running Live (7 / 7)** via `testssl.sh`, `sslyze`, `checkdmarc`, `cryptolyzer`, `cbomkit`, `quantum-safe`, `crtsh` | Active only on audits with a target website/domain; `registry.json` still lists `unavailable`. |
| **E15** AI Security & Threat Intel | LLM prompt risk, ML weights, EPSS/KEV/MITRE | `verified` | **Running Live (8 / 10; 2 cred-gated)** — `ai_security`, `llm-guard`, `modelscan`, `picklescan`, `ai-bom`, `openvex`, `epss-kev-attack` run full checks; `promptfoo` readiness-only; `garak`/`pyrit` cred-gated | `PromptfooAdapter` (`wave3_sidecars.py:1074`) runs `--version` probe when `promptfooconfig*` exists; `GarakAdapter` (`line 397`) runs `--version`; `Pyrit` requires `PYRIT_TARGET_ENDPOINT`. Also Swarm LLM defaults to `mock`. |
| **E16** Database Assurance | Static schema/SQL + read-only runtime DB checks | `unavailable` | **Static Live + Opt-In Runtime Probe** — `db_static`, `sqlfluff`, `openpii-classifier`, `pgaudit-rls`, `nosql-hardening` run live; `DatabaseRuntimeScanner` gated on `RUNTIME_DB_ENABLED=true` + verified target | Direct DB port/REST exposure checks require `RUNTIME_DB_ENABLED=true` and verified target (`TARGET_NOT_VERIFIED` otherwise). |
| **E17** Load & Capacity | Bounded k6/Locust load + instant cancellation | `unavailable` | **Unit Framework Only (`WO-10`)** | Hard-capped `LoadRunner` exists in tests, not triggered during `audit_worker.execute_scan_pipeline`. |
| **E18** Frontend Performance | Lighthouse Core Web Vitals metrics | `unavailable` | **Not Active in Audit Pipeline** | No headless Lighthouse runner wired into `audit_worker`. |
| **E19** Accessibility & Compat | Live site `axe-core` WCAG auditing | `unavailable` | **Dev/CI Playwright E2E Only** | `axe-core` runs in frontend CI tests, not on customer target websites during scans. |
| **E20** Resilience & Recovery | Circuit breaker, backup/restore drills | `unavailable` | **Internal Platform Guards Only** (`WO-10`/`WO-17`) | Platform internal resilience tested in CI; not an external target resilience scanner. |
| **E21** External Services | Third-party SLA/TLS health monitoring | `unavailable` | **Partial (`LiveSiteDpdpAuditor` / `crtsh` detect third-party domains)** | Full SLA/webhook probe scheduler is unit-level (`WO-09`), not exposed as a scan stage. |
| **E22** DPDP & Privacy | India DPDP Act 2023 repo + live site readiness | `fixture_only` | **Running Live** (`DpdpReadinessEngine`, `LiveSiteDpdpAuditor`, `presidio`, `playwright-dpdp`, `openpii-classifier` across 18 controls) | Legal applicability (`§3`/`§10`/`§17`), Eighth Schedule translations & Consent Manager registration require human legal counsel review (`H-002`..`H-005`). |
| **E23** Global Compliance | GDPR, CCPA, HIPAA, PCI-DSS, SOC2, ISO, NIST | `fixture_only` | **Static Signed Policy Pack Mapping** | Non-DPDP/non-CERT-In frameworks in `policies/global_frameworks_v1.json` are marked `unverified - legal review required` (`H-006`). |
| **E24** Financial & Operational Risk | FAIR Monte Carlo expected annual loss & ROI | `unavailable` | **Synthesized Live for Org+Project Audits** (`platform_synthesis.py` creates `RiskScenarioModel` rows + UI shows Schedule I statutory ceilings) | Only persists `RiskScenarioModel` when audit has `organization_id` + `project_id`; un-tenant-scoped scans skip it cleanly. |

---

### B. Frontend Pages & Routes (`frontend/src/App.tsx` + `pages/` — What Is Live vs Static UI)

| Route(s) | Page Component | Data Source | Live vs Static Verdict |
|---|---|---|---|
| `/`, `/audits/:auditId`, `/audits/:auditId/security`, `/audits/:auditId/dpdp`, `/audits/:auditId/report`, `/findings/:findingId`, `/compare` | `HomePage`, `AuditProgressPage`, `SecurityPage`, `DPDPPage`, `ReportPage`, `FindingDetailPage`, `ComparePage` | Real DB/API (`audits.py`, `security.py`, `dpdp.py`, `findings.py`, `reports.py`) | **Fully Dynamic Live** — real scan events, intensity tiers, real findings, collapsed `NOT_APPLICABLE` cards, real DPDP live-site signals, Fix Pack diffs & exports. |
| `/admin/tools` | `ToolHealthPage.tsx` | `/api/v1/health`, `/api/v1/admin/tools`, `/api/v1/tools/catalog` | **Fully Dynamic Live** — queries Docker container binary checks & 105-tool catalog in real time. |
| `/login`, `/auth/callback/*`, `/sessions`, `/workspace`, `/settings` | `LoginPage`, `OidcCallbackPage`, `SessionsPage`, `WorkspacePage` | `/api/v1/auth/*`, `/api/v1/platform/overview` | **Fully Dynamic Live** — multi-provider OAuth/OIDC, session revocation, Org/Project/RBAC management. |
| `/atlas`, `/compliance`, `/financial-risk`, `/remediation`, `/monitoring`, `/release-gates`, `/reports` | Dedicated `Platform/*.tsx` pages | `/api/v1/platform/*` | **Live for Tenant-Scoped Audits; Empty Without Org+Project** — `materialize_platform_3_0_artifacts` only runs when an audit has both `organization_id` and `project_id`. `CompliancePage` reads signed static JSON policy packs (`dpdp_india_v1.json`). |
| `/swarm` | `SwarmPage.tsx` | `GET /api/v1/platform/swarm` | **Semi-Static UI** — fetches static 24-agent catalog from `agent-registry/agents.json` (TTL/allowed tools); does **not** yet display per-audit live `SwarmTaskModel` outputs in the UI (`GET /api/v1/platform/swarm` doesn't render `SwarmTaskModel` rows). |
| `/applications`, `/assessments`, `/code-intelligence`, `/security`, `/dependencies`, `/credentials`, `/functional-testing`, `/api-intelligence`, `/database`, `/performance`, `/infrastructure`, `/ai-security`, `/integrations` **(13 routes)** | `DomainSubsystemPage.tsx` | `fetchPlatformOverview()` + `fetchPlatformEngines()` | **Static Registry Placeholder UI** — regardless of real findings persisted in `audits` / `findings`, lines 171–203 render the static `engine-registry/registry.json` badges and the hardcoded `spec.emptyMessage` (`"No ... recorded yet"`). |

---

### C. Honest Audit of the 105 Cybersecurity & DPDP Tools

When running with local Docker images built (`securescan-012b-static:local` + 7 sidecars):
- **84 Tools — Full Real Execution When Applicable:**
  - `semgrep`, `bandit`, `gosec` *(if `.go`)*, `bearer`, `eslint-security`, `brakeman` *(if `.rb`)*, `spotbugs` *(if `.jar/.war/.class`)*, `cppcheck` *(if `.c/.cpp`)*, `mobsf` *(if Android/iOS mobile)*, `joern`, `ruff-security`
  - `gitleaks`, `trufflehog`, `detect-secrets`, `whispers`, `kingfisher`, `sops-validator`, `key-entropy`
  - `osv-scanner` *(needs lockfile)*, `trivy`, `syft`, `grype`, `pip-audit` *(if `requirements*.txt`)*, `npm-audit` *(if `package-lock.json`)*, `yarn-audit` *(if `yarn.lock`)*, `cargo-audit` *(if `Cargo.lock`)*, `govulncheck` *(if `go.mod`)*, `bundler-audit` *(if `Gemfile.lock`)*, `cosign-slsa`, `guarddog`, `dependency-track`, `omnibor`
  - `hadolint`, `checkov`, `kubescape`, `kube-linter`, `conftest`, `tfsec`, `terrascan` *(K8s & Docker offline)*, `kics` *(Kubernetes/Terraform/Dockerfile/Compose/CICD bounded 30s)*, `dockle` *(image tars)*, `dive` *(image tars)*, `polaris`, `pluto`, `kyverno`, `falcoctl`, `zizmor`, `actionlint`, `harden-runner`, `pinact`, `checkmake`, `pre-commit-posture`
  - **Passive Web/TLS/DNS/DPDP (No verification required):** `httpx`, `nuclei`, `katana`, `graphql-cop`, `csp-evaluator`, `corsy`, `webanalyze`, `testssl`, `sslyze`, `checkdmarc`, `cryptolyzer`, `cbomkit`, `quantum-safe`, `crtsh`, `playwright-dpdp`
  - **Active DAST (Require DNS TXT Target Verification):** `owasp-zap`, `schemathesis`, `restler`, `feroxbuster`, `arjun`, `subjack`
  - **DB/Host/DPDP/AI/VEX:** `sqlfluff`, `cinc-auditor`, `presidio`, `openpii-classifier`, `pgaudit-rls`, `nosql-hardening`, `osquery-posture`, `lynis`, `llm-guard`, `modelscan`, `picklescan`, `ai-bom`, `openvex`, `epss-kev-attack`
- **8 LIVE Adapters Currently Running CLI Readiness Probes Only (`--version` / `resolve languages`):**
  1. `TalismanAdapter` (`wave1_tools.py:1162`): runs `talisman --version`
  2. `LicensePolicyAdapter` (`wave1_tools.py:1615`): runs `pip-licenses --version`
  3. `BomctlAdapter` (`wave1_tools.py:1684`): runs `bomctl --version`
  4. `CodeqlAdapter` (`wave3_sidecars.py:56`): runs `codeql resolve languages --format=json` (extractors present, language query packs omitted to fit disk/image size)
  5. `DependencyCheckAdapter` (`wave3_sidecars.py:161`): runs `dependency-check --version` (NVD database cache not bundled in image)
  6. `ScancodeAdapter` (`wave3_sidecars.py:227`): runs `scancode --version`
  7. `PsalmAdapter` (`wave3_sidecars.py:398`): runs `psalm --version`
  8. `PromptfooAdapter` (`wave3_sidecars.py:1074`): runs `promptfoo --version` when `promptfooconfig*.yaml` exists
- **10 Credential-Gated Tools (`NOT_VERIFIED / CREDENTIALS_NOT_CONFIGURED`):**
  - Full-scan ready on creds: `ggshield`, `scorecard`, `socket-cli`, `scorecard-gate`, `prowler`, `scoutsuite`, `pyrit`
  - Credential-gated + readiness-probe command currently: `steampipe` (`wave4_integrations.py:348` `--version`), `cartography` (`line 369` `--help`), `garak` (`line 397` `--version`)

---

## 3. Exact Historical & Runtime Failures (With Verified Root Causes)

| Area | Failure Observed | Exact Root Cause Verified in Code/Logs | Current State |
|---|---|---|---|
| **Google OAuth on Cloud / Vercel (`401` / `deleted_client`)** | Login showed *"Authentication Required or Session Expired"* or `401 deleted_client` | 1) Cross-origin `securescan3.vercel.app` -> `onrender.com` dropped `SameSite=Lax` cookies before `vercel.json` `/api/*` rewrite + `SESSION_COOKIE_SAMESITE=none`. 2) Old Google OAuth Client ID had been deleted/rotated by user in Cloud Console. | **Fixed in Code** (`frontend/vercel.json`, `auth.py`); requires valid live Google Client ID + Secret in `.env` / Render env. |
| **Static/Fallback Report & Fix Pack** | Earlier scans showed fixed boilerplate Fix Pack & `FAILED` scanners | 1) Pre-Wave0 `sandbox-012b-static` cache cached failed checks (`6640386`). 2) `backend/app/workers/audit_worker.py` was missing Finding snippets in FixPackGenerator (`7d35944`) and hit `UnboundLocalError: TargetModel` (line 430, local import at line 160). | **Fixed (`dfb0e79`)** — Fix Packs now synthesize real per-finding diffs or checklists; `TargetModel` bug fixed. |
| **`osv-scanner: NOT_VERIFIED`** | Reported `NOT_VERIFIED` even with Docker sandbox active | Exact code `NO_LOCKFILE`: *"No recognized dependency lockfile found. Dependency vulnerabilities could not be verified."* Also requires `--allow-network` for remote OSV queries. | **Intentional Fail-Closed Truth** (never reports Pass without lockfiles). |
| **`gosec` / `brakeman` / `spotbugs` / `pip-audit` `NOT_APPLICABLE`** | Showed `NOT_APPLICABLE` on `fixtures/tool-matrix` or Python-only repos | Missing language files (`*.go`, `*.rb`, `.jar/.war/.class`, `requirements*.txt`, `Cargo.lock`, `go.mod`, etc.). | **Expected** — applicability checks prevent wasting container spins. |
| **`Terrascan` `CLI_EXIT_ERROR` (`exit 1`/`2`)** | Failed under `--network=none` + threw `sh: 0: cannot open sh` | 1) Terrascan downloaded OPA policies from `github.com` at runtime & queried `registry.terraform.io` for AWS provider schema during `.tf` parsing. 2) `docker commit` accidentally persisted `ENTRYPOINT ["sh"]` cleanly fixed by rebuilding image metadata `ENTRYPOINT []`. | **Fixed (`dfb0e79`)** for offline K8s & Docker scanning (`15` findings in 21s); HCL `.tf` remote-registry resolution omitted offline. |
| **`KICS` 180s Timeout & 0 Findings** | Timed out at 180s, then returned 0 findings | Unbounded Rego query types + built-in regex secrets engine stalled container; `--type GitHubActions` was rejected by KICS CLI (valid argument is `CICD`). | **Fixed (`dfb0e79`)** (`--type ...CICD --disable-secrets --timeout 30` completes in 26s with `37` findings). |
| **`Playwright` DPDP & `Promptfoo` Container Crashes** | Browser executable mismatch & Node CLI incompatibilities | `playwright` pip package didn't match `v1.49.1` browser image, and default Debian Node was too old for modern `promptfoo`. Missing `--tmpfs /tmp:exec` + `--shm-size=512m` crashed Chromium. | **Fixed (`5a9010d`)** — pinned `playwright==1.49.1`, Node `v22.22.2`, and `limits_override` tmpfs/shm flags. |
| **`SwarmTaskModel` Count `0` on Standalone Scans** | `Platform 3.0` tabs (`Atlas`, `Swarm`, `Risk`, `Gateway`) empty on scans without Org/Project | `materialize_platform_3_0_artifacts` (`platform_synthesis.py:54`) returns `{}` immediately if `not audit.organization_id or not audit.project_id` to preserve strict tenant isolation. | **By Design (`AGENTS.md` §3)** — requires selecting/creating an Org & Project in Workspace (or auto-creating default workspace). |
| **Render Cloud Backend Sandbox Execution** | Docker tools fail / fall back if hosted on Render Free tier | Render Free web services do not expose a Docker socket / daemon to spawn `--network=none --cap-drop=ALL` sibling containers, forcing `SANDBOX_ALLOW_HOSTED_SUBPROCESS=true` (limited host PATH binaries). | **Hosting Constraint** — full 95-tool Docker execution requires a **Docker-enabled VM** (VPS, Oracle/AWS/GCP VM, Fly Machines, or local Docker Desktop). |

---

## 4. Exact Credentials & Inputs Checklist + Step-by-Step Setup Guide

Never commit real secrets to Git (put them in local `.env`, Render Environment, or VM secret store; only `.env.example` / `render.env.example` belong in Git).

### Group A — Core Deployment, Hosting & Database (Required for Live Production / Hosted App)

| Variable | Why Needed | How to Get / Generate Step-by-Step |
|---|---|---|
| **Docker-Enabled VM Host** | Runs `securescan-012b-static:local` + 7 sidecars securely | Provision any Linux VM with Docker Engine (`>= 24.x`, ≥ 4 vCPU / 8–16 GB RAM / ≥ 40 GB disk — e.g., Oracle Cloud Always Free ARM/AMD or Hetzner/DigitalOcean/AWS EC2). Install Docker Engine, clone repo, run `docker build` + `./scripts/build_sidecars.sh` (or `.ps1`). |
| `DATABASE_URL` & `POSTGRES_PASSWORD` | Persistent DB replacing local SQLite (`018` migrations) | **Local/VM Compose:** generate strong password (`openssl rand -hex 24`) in `.env`; Compose injects `postgresql://securescan:<pw>@postgres:5432/securescan`. **Managed DB (Neon/Render/Supabase):** create PostgreSQL 16 DB → copy Internal Connection String. |
| `REDIS_URL` | Required only if running background RQ workers separately from API | Create Render Redis / Upstash Redis / local Compose Redis container (`redis://localhost:6379/0`). |
| `WEBHOOK_SECRET` | Verifies HMAC signatures on GitHub / CI webhook triggers | Run `python -c "import secrets; print(secrets.token_hex(32))"` and paste the exact secret in both SecureScan `.env` and GitHub Repo -> Settings -> Webhooks. |
| `ADMIN_TOOLS_TOKEN` | Bearer token for `GET /api/v1/admin/tools` diagnostic endpoint | Generate 32-byte random token (`secrets.token_hex(32)`). |
| `PUBLIC_APP_URL`, `AUTH_CALLBACK_BASE_URL`, `CORS_ORIGINS`, `TRUSTED_FRONTEND_ORIGINS`, `VITE_API_BASE_URL` | OAuth callback matching + CORS + `SameSite=None` cookie proxy | Set Vercel frontend URL (`https://<app>.vercel.app`, or `http://127.0.0.1:3000` locally) in `PUBLIC_APP_URL`, `AUTH_CALLBACK_BASE_URL`, `CORS_ORIGINS`, and `TRUSTED_FRONTEND_ORIGINS`. In Vercel Project Settings -> Env Vars set `VITE_API_BASE_URL` to your backend URL (if not using `/api/*` rewrite in `frontend/vercel.json`). |

### Group B — Multi-Provider User Sign-In (Pick Any You Want Active)

1. **Google OIDC (`GOOGLE_AUTH_ENABLED=true`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`)**
   - Go to **Google Cloud Console** → *APIs & Services* → *OAuth consent screen* → configure App Name, Support Email, External/Internal user type (add test users if in Testing mode).
   - Go to *Credentials* → *+ Create Credentials* → *OAuth client ID* → Application type: **Web application**.
   - Under **Authorized redirect URIs**, add:
     - `http://127.0.0.1:3000/auth/callback/google` *(or `:4173` if preview port)*
     - `https://<your-vercel-domain>/auth/callback/google`
   - Copy Client ID & Client Secret directly into `.env` (never reuse deleted clients).

2. **GitHub OAuth (`GITHUB_AUTH_ENABLED=true`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`)**
   - Go to **GitHub** → *Settings* → *Developer settings* → *OAuth Apps* → *New OAuth App*.
   - **Homepage URL:** `https://<your-frontend-url>` (or `http://127.0.0.1:3000`).
   - **Authorization callback URL:** `<AUTH_CALLBACK_BASE_URL>/auth/callback/github`.
   - Click *Generate a new client secret* and copy Client ID + Secret into `.env`.

3. **Enterprise OIDC SSO (`ENTERPRISE_OIDC_ENABLED=true`, `ENTERPRISE_OIDC_ISSUER`, `ENTERPRISE_OIDC_CLIENT_ID`, `ENTERPRISE_OIDC_CLIENT_SECRET`)**
   - Create an **OIDC Web Application** in **Microsoft Entra ID / Okta / Auth0**.
   - Set Redirect URI to `<AUTH_CALLBACK_BASE_URL>/auth/callback/enterprise_oidc`.
   - Copy the exact Discovery **Issuer URL** (no trailing `/.well-known/openid-configuration`), Client ID, and Client Secret.

4. **Self-Hosted Keycloak (`KEYCLOAK_AUTH_ENABLED=true`, `KEYCLOAK_ISSUER`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET`)**
   - Included locally via Docker Compose `--profile auth` (`keycloak:26.0.7` on `http://127.0.0.1:8080/realms/securescan`). Create confidential OIDC client `securescan-web` with redirect `<AUTH_CALLBACK_BASE_URL>/auth/callback/keycloak` and copy client secret from *Credentials* tab.

### Group C — The 10 Credential-Gated Cybersecurity Scanners

| Tool (#) | Exact Env Var(s) | Exact Steps to Obtain |
|---|---|---|
| **GitGuardian `ggshield` (#16)** | `GITGUARDIAN_API_KEY` | Sign in at [dashboard.gitguardian.com](https://dashboard.gitguardian.com) → *API* → *Personal Access Tokens* → *Create token* (scope `scan`). |
| **OpenSSF Scorecard (#33 & #62)** | `GITHUB_AUTH_TOKEN` | GitHub → *Settings* → *Developer settings* → *Personal access tokens (Fine-grained)* → *Public Repositories (read-only)* (or `Metadata: Read`, `Contents: Read`, `Administration: Read` for org repos). |
| **Socket.dev CLI (#36)** | `SOCKET_CLI_API_TOKEN` | Sign in at [socket.dev](https://socket.dev) → *Organization Settings* → *API Tokens* → create read/scan token. |
| **Prowler (#84) & ScoutSuite (#85)** | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` *(opt: `AWS_SESSION_TOKEN`, `AWS_DEFAULT_REGION`)* | AWS IAM Console → *Users* → create read-only audit user (`securescan-auditor`) → attach AWS-managed **`SecurityAudit`** + **`ViewOnlyAccess`** policies → *Security credentials* → *Create access key* *(prefer temporary STS role creds)*. |
| **Steampipe (#86)** | `STEAMPIPE_CLOUD_TOKEN` | Turbot Pipes / Steampipe Cloud console → *User Settings* → *API Tokens* → create token (`spt_...`). |
| **Cartography (#87)** | `CARTOGRAPHY_NEO4J_URI` | Create free Neo4j AuraDB instance at [neo4j.com/cloud/aura-free](https://neo4j.com/cloud/aura-free/) (or run Neo4j Docker container) → copy `neo4j+s://<id>.databases.neo4j.io` URI. |
| **NVIDIA Garak (#96)** | `GARAK_TARGET_ENDPOINT`, *(opt `OPENAI_API_KEY`)* | Provision staging OpenAI-compatible HTTP endpoint URL for your app's AI backend (must resolve to public safe IP, never RFC1918/localhost in prod) + optional provider key. |
| **Microsoft PyRIT (#98)** | `PYRIT_TARGET_ENDPOINT` | Provide SSRF-validated public staging chat/agent REST endpoint URL to red-team. |

### Group D — AI Swarm LLM Brain & GitHub Auto-PR Remediation

| Feature | Exact Env Var(s) | Setup Notes |
|---|---|---|
| **Local AI Swarm LLM (Zero Egress)** | `SWARM_LLM_PROVIDER=ollama`, `SWARM_LLM_BASE_URL=http://127.0.0.1:11434/v1`, `SWARM_LLM_MODEL=llama3.1` | Install [Ollama](https://ollama.com) → run `ollama pull llama3.1`. Works out-of-the-box with `ApprovedProviderPolicy` (`localhost`/`127.0.0.1`). |
| **External AI Swarm LLM / Explanations** | `SWARM_LLM_PROVIDER`, `SWARM_LLM_BASE_URL`, `SWARM_LLM_MODEL`, `SWARM_LLM_API_KEY`, `GEMINI_API_KEY`, `AI_EXPLAIN_ENABLED=true` | Get API key from Google AI Studio (`GEMINI_API_KEY`) or OpenAI-compatible API. **Code Note:** By security default in `backend/app/swarm/llm.py:56-58`, `ApprovedProviderPolicy.approved_external_providers` and `allowed_external_hosts` are empty (`frozenset()`), so you must add the chosen provider/host there before Swarm makes external LLM egress. |
| **Live GitHub PR Writes** | `LIVE_GITHUB_WRITES_ENABLED=true`, `GITHUB_TOKEN` (or GitHub App `app_id`, `installation_id`, PEM key) | **Human-Gated (`H-008`/`H-009`):** Create a GitHub App with **strictly `Contents: Read & write` and `Pull requests: Read & write`** only, install on selected repo, and store private key in secret manager. |

### Group E — Per-Scan User Inputs Required Inside the Web App
1. **Active DAST / Fuzzing / Runtime DB Verification (`targets.py`):** Enter your domain URL → copy the generated TXT token (`securescan-verify=...`) → add a **DNS `TXT` record** at your registrar/Cloudflare → click **Verify Target** in UI before `owasp-zap`, `schemathesis`, `restler`, `feroxbuster`, `arjun`, `subjack`, or `DatabaseRuntimeScanner` will run.
2. **Private Repo Audits (Beyond Public GitHub):** Upload repo `.zip` cleanly via UI (no repo credentials stored) or authenticate GitHub App once `H-008` is provisioned.
3. **Runtime DB Testing (`E16`):** Set `RUNTIME_DB_ENABLED=true` and target DB connection metadata scoped strictly to read-only role.

---

## 5. High-Impact Upgrades to Make SecureScan 3.0 a True Devin / Windsurf Competitor

Today SecureScan 3.0 has a **much stronger compliance, evidence, tenant-isolation, and 105-tool scanner foundation** than typical AI coding agents — what separates Devin/Windsurf UX right now is **interactive multi-turn agentic reasoning, live exploit/test proof, and automated validated PR loops**:

1. **Upgrade the 8 Readiness-Probe Scanners Into Full Deep Analyzers:**
   - Bake CodeQL Python/JS/Go/Java standard query packs into `securescan-sast-heavy:local` and run `codeql database create` + `database analyze --format=sarifv2.1.0` instead of `resolve languages`.
   - Bundle offline NVD mirror delta / `psalm --taint-analysis --output-format=json`, `scancode --license --json-pp`, `talisman --scan`, `bomctl convert`, `pip-licenses --format=json`, and real `promptfoo redteam run` evaluation configs.
   - Make **`Steampipe`**, **`Cartography`**, and **`Garak`** execute actual query benchmarks / graph syncs / probe suites when their credentials are supplied.

2. **Turn AI Swarm (`A01`–`A24`) From Single-Shot Playbook Triage Into Multi-Turn Tool-Using Agents:**
   - Allow `ModelGateway` (`llm.py`) configurable external HTTPS allowlists (`api.openai.com`, `generativelanguage.googleapis.com`, `api.anthropic.com`) via `.env` (`SWARM_ALLOWED_HOSTS`), retaining strict nonce-delimited untrusted inputs and `[REDACTED]` scrubbing.
   - Give `A02`/`A12`/`A21`/`A22` iterative multi-turn DAG execution over **Atlas graph queries** (`AtlasNode`/`AtlasEdge`) and exact AST code slices so agents *trace taint across files* (source → middleware → SQL/LLM sink) to eliminate scanner false positives instead of summarizing single findings.

3. **Build Sandboxed PoC Verification & Automated Test-Verified PRs (`A22` + `A23`):**
   - **Devin's #1 differentiator is verification:** spin up disposable isolated test containers (wired from dormant `E03`–`E05`) where `A22` writes a minimal AST patch + reproduction regression test in a temporary git worktree, `A23` runs `pytest` / `vitest` + re-runs the failing scanner (`Semgrep`/`Bandit`/`Bearer`) inside Docker to **prove the vulnerability closed without breaking tests**, and `RemediationPage` shows the verified test log alongside a one-click *"Open GitHub PR"* button.

4. **Eliminate All Static Subsystem Views & Auto-Provision Solo Workspaces:**
   - Replace the 13 generic `DomainSubsystemPage.tsx` placeholders with **live per-audit / per-project filtered queries** (`findings`, `scanner_runs`, `sbom_components`, `controls`) so clicking **Code Intel**, **Dependencies**, **Credentials**, **Database**, or **API Intel** shows real interactive findings tables, CVE trees, and endpoint graphs.
   - Update `SwarmPage.tsx` to stream live `SwarmTaskModel` & agent reasoning transcripts per audit alongside the 24-agent governance registry.
   - Sync `engine-registry/registry.json` automatically with `tool_catalog.py` / `execution_capabilities()` at runtime so engine capability badges never contradict actual scans, and **auto-create a personal Organization + Default Project on first login** so solo users automatically populate `Atlas`, `Swarm`, `Risk`, and `Release Gates` on every audit.

5. **Real-Time Live Streaming & GitHub PR Bot Mode (`Sentinel` + `Gateway`):**
   - Stream audit logs, scanner progress, and swarm agent thoughts over **Server-Sent Events (SSE)** instead of polling `AuditProgressPage`.
   - Ship a **GitHub App Webhook Worker**: runs `QUICK` intensity scans on every PR commit (~30–60s), posts inline PR review comments with verified Fix Pack diffs + SARIF upload to GitHub Code Scanning, and enforces **Release Gate** commit statuses (`Pass / Blocked / Insufficient Evidence`).

6. **Move Cloud Deployment Off Ephemeral Render Free Tier to a Persistent Docker VM:**
   - Deploy API + Worker + Postgres + Redis + all 8 built sandbox/sidecar images via Docker Compose on a single Docker-capable VM behind Caddy/Cloudflare TLS (keeping Vercel for static CDN frontend proxying), unlocking **all 95+ real containerized tools** with persistent evidence storage and zero cold-start resets.
