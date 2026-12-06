# Dependency and ownership register

Baseline revision `a5b56e632c76540a379eca288a2211658e7553f3`. Owners below are proposed roles. No named ownership or acceptance sign-off was established in Phase 01.

| Dependency or decision | Current source and status | Prerequisite / acceptance evidence | Proposed accountable role |
|---|---|---|---|
| Repository and specifications | Parent checkout is current implementation. Kit supplies target. Both kit and Upgrade were untracked. | Repository owner approves artifact placement and reviewed branch. QA rechecks traceability. | Repository maintainer |
| Python runtime and packages | `.python-version`, `backend/requirements.txt`, Python 3.11/3.12 Dockerfiles, Windows host with mismatched pins. | Resolve runtime matrix and dependency constraints. Reproduce direct/transitive packages and installation in isolation. | Build engineering |
| JS runtime and packages | `frontend/package.json`, lockfile, Docker Node 20, local Node 24. | Test frozen lock install and normal build on supported release runner. Verify distribution obligations. | Frontend maintainer |
| SQLAlchemy, SQLite, PostgreSQL and Alembic | Four revisions, 25 models and SQLite smoke success. | Test PostgreSQL migration, constraint/index/type parity, upgrade on representative data and restore. Keep compatibility with populated databases. | Data platform |
| Redis/RQ and job control | Inline fallback and RQ startup under `app/workers/`, no production evidence. | Select reviewed queue policy and support matrix. Verify leases, duplicate handling, cancellation and partial-failure recovery. Celery is a target candidate pending an ADR. | Execution platform |
| Container/tool isolation | Docker, Bubblewrap/nsjail abstraction, hosted subprocess and two Compose manifests. Docker daemon unavailable locally. | Approve a supported execution boundary, egress, budgets, image provenance, runner permissions and validation plan. | Security/platform |
| External tool suite | Manifest includes Semgrep, Gitleaks, TruffleHog, OSV-Scanner, Trivy, Syft, Bandit, Checkov, Hadolint, zizmor, actionlint, Retire.js, pip-audit, eslint-plugin-security and gosec. | Per-tool version, checksum, licensing, data/ruleset provenance, platform, isolation, parser compatibility, and sanctioned update path. CodeQL and other blueprint candidates require separate approval before distribution. | Engine maintainers and legal |
| GitHub read/write and webhooks | Import services, synthetic PR integration, HMAC helper and workflow. | Scoped provider app decision, safe test project, delivery verification and failure truthfulness. Explicit authorization before external writes. | Integrations owner |
| Identity, secrets and evidence storage | Session capability, DB and local report/worktree paths. OIDC/MFA, private secret store and object storage are target architecture. | Approve deployment-specific identity, role policy, trust boundary, data retention and encrypted storage. | Identity and data governance |
| Model inference, indexing and graph | Current deterministic/optional explanation interface. Blueprint candidates include local inference, LangGraph, pgvector and graph tooling. | Choose supported models after privacy, latency, resource and model-license reviews. Establish typed tasks, scoped retrieval and provenance fixtures. | AI architecture |
| Authorized connectors and telemetry | Static DB, IaC and selected integrations. Private read-only provider connectors, observability and recovery tooling remain target requirements. | Scoped customer approval model, synthetic provider/staging fixtures, telemetry minimization and edition compatibility. | Platform integrations and SRE |
| Compliance and financial assumptions | YAML policies, legal references and deterministic readiness code. | Review official policy sources and versions, rights to distribute standards-derived content, applicable controls, manual evidence owners and auditable risk assumptions. | Privacy/legal and risk owner |
| Reports and exports | WeasyPrint/ReportLab pins, active local ReportLab metadata, JSON/PDF redaction fixture, SARIF and Markdown route coverage. | Verify both supported renderers, native dependencies, artifact controls and semantic formats under pinned deployment. | Reporting maintainer |
| Release packaging and licensing | No tracked project license. Local dependency metadata and package manifests provide inventory. No deployment edition verified. | Counsel or maintainers determine project license and transitive, image, tool, ruleset, model, font and fixture obligations before redistribution. Reproducible builds for each edition. | Release owner and legal |
| Independent review | Phase completion report and source maps delivered. | Reviewer signs the audit disposition and records remaining blockers, permissions and validation scope. | QA/security reviewer |

The kit defines the future stack. Any decision to retain, replace or combine existing queue, policy, evidence or execution components requires compatibility evidence and an ADR before implementation.

## Phase 01.2 handoff

Build engineering owns a pinned isolated Python environment, the 15-tool lock provenance and release digests, and migration acceptance on PostgreSQL. SRE owns Redis/RQ, Compose runtime, worker isolation and trusted egress configuration. Integrations owns the authorized GitHub provider and verified patch workflow. Identity owns project and organization authorization beyond legacy repository session grants. Security and QA own independent remediation verification, historical evidence disposition and the remaining gate.

## Phase 01.2B recovery

The worktree now has a validated Windows Python 3.11 wheel lock. RQ, PostgreSQL, Redis and backend startup have working disposable fixtures. The existing host Python remains separate. Windows WeasyPrint wheel loads only with native GLib/Pango dependencies available, so ReportLab is the verified Windows renderer. Build engineering owns transitive locks, image digests and upstream tool signature/licensing verification. SRE and security own a supported isolated worker boundary. Identity and integrations own the Phase 02 and Phase 13 requirements recorded in the [completion report](../phase-reports/PHASE_01_REMEDIATION_COMPLETION.md).

## Final Phase 01 verification and ownership

| Dependency or boundary | Verified evidence and next owner |
|---|---|
| Windows application runtime | Clean Python 3.11 Windows lock installation and application imports passed. Baseline maintainers own snapshot refresh and platform marker verification. |
| PostgreSQL / SQLite | PostgreSQL 16.15 and SQLite disposable migrations verified. Baseline migration maintainers own FR-04 and index parity. Exact Compose PostgreSQL patch release remains unverified. |
| Redis / RQ | Redis 7.4.1 and RQ 2.1.0 synthetic lifecycle verified. Worker maintainers own FR-02 and readiness changes. Phase 03 owns isolated runtime and cancellation. |
| Bubblewrap / hosted runtime | Bubblewrap 0.8.0 version probe passed. Actual namespace probe failed. Baseline maintainers own static dispatch closure and Phase 03 owns verified isolation. |
| Secret-scanner binaries | Managed Linux Gitleaks 8.21.2 and TruffleHog 3.88.3 verified standalone. Phase 08 owns adapter validation. Phase 17 owns licensing and distribution acceptance. |
| OSV-Scanner / Trivy / zizmor | External runtime unverified. Baseline maintainers own truthful evidence, and Phase 08 owns external adapter acceptance. |
| WeasyPrint / ReportLab | Native Windows WeasyPrint failed loading GObject. ReportLab emitted PDF output. Report maintainers own accurate capability reporting. |
| External identity and integrations | Phases 02, 06 and 13 own identity, AI gateway and GitHub provider gates respectively. |

[Final evidence and decision](../phase-reports/PHASE_01_FINAL_ACCEPTANCE.md)
