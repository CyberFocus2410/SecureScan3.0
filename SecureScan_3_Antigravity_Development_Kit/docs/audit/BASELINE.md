# Phase 01 implementation baseline

Audit date 5 December 2026 (Asia/Calcutta). Application revision `a5b56e632c76540a379eca288a2211658e7553f3`. The baseline is the parent checkout. The engineering kit is a pre-existing untracked directory and its local specification documents govern the target, independently of the application revision.

## Repository and runtime inventory

- **Source tree.** 318 Git-tracked entries before audit output. `backend/app/` holds the FastAPI control plane and workers, `backend/migrations/` holds Alembic, `frontend/src/` holds the React UI, `policies/` holds versioned YAML, `fixtures/` holds local examples, and `infrastructure/`, `scripts/`, `.github/`, `compose.yaml` and `render.yaml` hold operational entry points. `securescan.py` and `securescan.bat` are local launchers. Root `docs/`, ADRs and reports describe earlier SecureScan work. Their pass claims are historical.
- **Git.** On `main...origin/main`, no tracked changes initially. Untracked `SecureScan_3_Antigravity_Development_Kit/` and `Upgrade/` already existed. Local `.git` was read-only under the permission profile. The audit documents were added to the kit as local working files and need reviewed placement before committing.
- **Backend stack.** FastAPI, Pydantic Settings, SQLAlchemy, Alembic, Uvicorn, httpx, YAML policies, Redis/RQ plus an in-process background fallback. SQLite for local dev and PostgreSQL in Compose. `backend/requirements.txt` pins direct Python dependencies, with no checked-in transitive Python lock found.
- **Frontend stack.** React 18, TypeScript, Vite 6, Tailwind 3, React Router, TanStack Query and Lucide. Production API calls use `frontend/src/services/api.ts`. A mock data module is imported behind `USE_MOCK = false`. The UI stores a session UUID in browser storage, polls audit events and includes a PWA manifest/service worker file. No real browser or service worker test ran.
- **Execution flow.** Repository registration supports GitHub URL parsing. ZIP/folder intake uses `api/v1/repositories.py` and `services/repo_upload.py`. Audit intake persists records and queues RQ when Redis is reachable, with a FastAPI background task fallback. `workers/audit_worker.py` imports a pinned revision or uploaded worktree, runs configured/fallback scanners, normalizes observations, runs security/DPDP evaluation, optionally invokes the existing runtime pipeline, emits DB events and cleans up worktrees according to pipeline behavior. This is source inspection. Selected API tests replace execution with a no-op.
- **Assessment and reporting.** Python/JS-oriented custom patterns, third-party adapters, secret detection/redaction, API and DB inspection, IaC configuration, AI static checks, SBOM, correlation, controls/readiness and risk hints are present. Findings, evidence, tool runs and remediation actions are persisted. Reports include PDF/JSON and SARIF/Markdown exports plus CycloneDX/SPDX SBOM and a fix pack. See the matrix for each subsystem and engine.
- **Integrations.** GitHub read/import, GitHub PR and comment generation paths, configurable model-related settings with deterministic/mock explanation, webhooks/HMAC, schedule change detection, RQ, and CLI/CI gate code. The PR service's configured-credential branch synthesizes successful status without remote integration. No recurring entry point for the schedule service was found. No installed Swarm model gateway, cloud provider connector, private DB connector or external storage control plane was found.

## Route and UI inventory

The configurable API base defaults to `/api/v1`. There are 44 explicit v1 operations plus the API root and FastAPI-generated documentation routes. Operation names below follow the router groups in `backend/app/api/v1/`.

| Router | Current route surface |
|---|---|
| health | GET health |
| repositories | POST register, POST upload, GET by ID |
| audits | GET list, POST start, GET by ID, GET event list, POST cancel, GET risk intelligence, GET attack surface, GET compare |
| targets | POST register, GET list/by ID, POST challenge and verification, GET/POST scope, GET/POST consent |
| findings | GET audit scanner runs, GET audit findings, GET finding detail, POST explain, POST create PR, PATCH status |
| security | GET security controls, coverage and remediations |
| dpdp | GET controls, POST profile, GET data flows, legal exposure and readiness |
| reports | POST report generation, GET report status/download, GET CycloneDX, SPDX, SARIF, Markdown and fix pack |
| admin | GET tool diagnostics |

Nine frontend routes in `frontend/src/App.tsx` cover the home/submission page, audit progress, security, DPDP, report, comparison (audit-specific and global), finding detail and admin tool health. Existing visualization components support risk gauges and attack-surface views. The event endpoint returns a JSON list and the progress page polls about every 1.5 seconds.

## Persistence and migrations

`backend/app/models/models.py` declares 25 tables.

- **Repository and assessment:** repositories, audits, scanner_runs, tool_runs, audit_events, scan_comparisons.
- **Targets and scope:** targets, target_verifications, scan_profiles, scan_scopes, consent_records, test_accounts, assets, endpoints.
- **Findings and evidence:** findings, evidence, sbom_components, remediation_actions, report_artifacts.
- **Policy and legal reference:** control_catalogue, control_results, owasp_mappings, dpdp_profiles, legal_sources, penalty_categories.

Alembic chain `001_initial_tables → 002_add_tool_runs_table → 003_add_unified_findings_and_targets → 004_add_finding_lifecycle_columns`. Scratch SQLite migration round-trip reached head twice and matched ORM table/column names. Import-time `create_all` is a separate boot path. SQLite name parity supplies no evidence for PostgreSQL, type/constraint parity, live data upgrade, backfills or restore.

## Environment inventory, names only

| Source | Names |
|---|---|
| App and environment samples | PROJECT_NAME, VERSION, API_V1_STR, ENVIRONMENT, DEBUG, DATABASE_URL, REDIS_URL, RQ_QUEUE_NAME, AS_OF_DATE, SANDBOX_BACKEND, SANDBOX_ALLOW_HOSTED_SUBPROCESS, CORS_ORIGINS, CORS_ORIGIN_REGEX, SECURITY_HEADERS_ENABLED, RATE_LIMIT_ENABLED, RATE_LIMIT_REQUESTS_PER_MINUTE, WEBHOOK_SECRET, BASE_DIR, POLICY_DIR, WORKTREE_STORAGE_DIR, REPORTS_STORAGE_DIR, GEMINI_API_KEY, AI_EXPLAIN_ENABLED |
| Compose and platform/build integration | POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB, DAST_ENABLED, RENDER, PYTHON_VERSION, PIP_PREFER_BINARY, CARGO_HOME |
| Frontend | VITE_API_BASE_URL, VITE_API_URL |

`DAST_ENABLED` is consulted by target logic, appears in Compose, and is missing from the Pydantic settings model. Existing local DB and scan report artifacts are ignored by Git. Their contents were outside the audit. Configuration samples and source declarations were used for this inventory.

## Deployment and licensing

- Root Compose defines PostgreSQL, Redis, API, static worker, web, a dedicated dynamic worker service, and optional lab services. Its dedicated worker Dockerfile invokes a Python module absent from source. A second Compose file under `infrastructure/` mounts the host Docker socket. Python images vary between 3.11 and 3.12; frontend Dockerfile uses a Node 20 build stage with nginx delivery. Images are tag-based.
- Render and Vercel configuration/examples exist. The Render build references the Python tool installer. GitHub Actions pins action revisions and defines the SecureScan gate workflow. No platform, image, workflow or edition was exercised end to end.
- No tracked project LICENSE, NOTICE or COPYING file was found. Frontend lockfile v3 has 195 non-root package entries with a license field. Declared counts are MIT 178, ISC 11, Apache-2.0 4, CC-BY-4.0 1 and BSD-3-Clause 1. This is metadata, with no license texts or redistribution rights independently verified.
- `tools.lock` lists 15 versioned entries with SHA-256 fields. It lacks per-tool verified license and parser metadata. Source-level diagnostics/bootstrap availability is distinct from a callable adapter. Some manifest tools have no dedicated runner adapter. Artifact provenance, checksum correctness/enforcement across all install paths, update tracking, container terms, policies, scanner rulesets and fixture/model rights remain open. See the dependency register.

## Tests and observations

Test inventory has 27 unit, 18 integration and 3 security modules, plus the shared fixture in `backend/tests/conftest.py`. Local fixtures cover Python/Node, API, authorization, AI, DPDP, DB and IaC cases, including known clean and negative inputs. The shared DB fixture rolls back open transactions, but tests can commit. Test runs that write DB state used a process-local temporary SQLite database.

Exact command blocks are in the [phase report](../phase-reports/PHASE_01.md). These rows are observations from this audit.

| Check | Exit | Observed result |
|---|---:|---|
| Defensive regression selection | 0 | 53 passed, 6 warnings. Included in-process root/health and repository/audit API, one cross-session denial case, deduplication/quota, model boot schema, DTOs, rules, explanations with mock providers, report redaction and report exports. |
| Passive parser/scanner selection | 0 | 13 passed, 4 warnings. In-process fixture inputs for custom static security, SBOM and missing-lockfile status, IaC configuration, DB static checks, and AI static checks. |
| Initial defensive harness | 1 | 38 passed, 2 failed, 7 warnings. The guard blocked Windows' own asyncio socket pair. This was a harness issue. |
| First harness retry | 1 | No tests ran. The installer patch needed `backend` on the Python import path. The corrected retry produced the 53 passes above. |
| SQLite Alembic round-trip | 0 | Head reached, 25 actual tables matched 25 ORM tables by name and columns, 0 mismatches, downgrade to base and re-upgrade succeeded. |
| Tracked Python syntax parse | 1 | 191 inputs, one parse error at `backend/scripts/install_tools.py:132`. Installer was never executed. |
| Frontend type-check | 0 | TypeScript completed with no diagnostics. |
| Frontend default build | 1 | esbuild reported parent-directory access denied while resolving Vite config under the restricted Windows checkout. |
| Frontend build with runner config loader | 0 | Vite 6.4.6 transformed 1,639 modules and built successfully. Main JS 359.46 kB (gzip 97.26 kB) and CSS 51.00 kB (gzip 8.53 kB). |
| Installed dependency consistency | 1 | `pip check` reported the installed google-genai distribution's Pydantic constraint conflicts with the installed Pydantic. |
| Docker client/server version query | 1 | Client 29.6.1, client config access denied and daemon named pipe missing. |

Host versions were Python 3.11.9, Node 24.18.0, npm 11.16.0, pytest 9.1.1, FastAPI 0.111.0, Pydantic 2.7.4, Pydantic Settings 2.16.3, SQLAlchemy 2.0.52, Alembic 1.20.0, httpx 0.28.1 and ReportLab 5.0.1. Local metadata queries did not find RQ or WeasyPrint. The tests therefore do not establish pin fidelity, RQ behavior or WeasyPrint rendering. Tool lookup found Bandit and Gitleaks commands on the inherited PATH. Actual installed versions and behavior were not established.

See the [gap register](GAP_REGISTER.md) for the security review, delivery blockers and acceptance evidence needed.
