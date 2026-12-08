# SecureScan 3.0 capability matrix

Baseline revision `a5b56e632c76540a379eca288a2211658e7553f3`. Paths beginning with `app/` are relative to `backend/`. This matrix compares the current code to the kit's [PRD](../MASTER_PRD.md), [FRD](../MASTER_FRD.md), and [acceptance criteria](../ACCEPTANCE_CRITERIA.md). For tests and limits see the [baseline](BASELINE.md).

- **Tested subset** means selected local tests passed for the named implementation slice.
- **Implemented, Not Verified** means source exists and Phase 01 lacks execution evidence for that slice.
- **Blocked** means the implementation is incomplete or the required verification environment was unavailable.
- **Documented only** means the kit defines the target. **Absent** means no corresponding runtime component was found in the audited revision. Related baseline code is listed where it exists.
- Phase 01 awards zero full 3.0 engine or agent acceptances.

## Assessment engines

| ID | Requirement | Baseline classification and source | 3.0 gap / evidence boundary |
|---|---|---|---|
| E01 | Repository Intelligence | Implemented, Not Verified. `app/services/github_import.py` detects languages/frameworks, `app/services/repo_upload.py` ingests local files, and `app/scanners/custom.py` performs limited analysis. | Revision-aware index, calls/imports/topology, coverage and provenance. Passive SAST tests cover selected detectors only. |
| E02 | Code Quality | Absent. Frontend `package.json` type-check verifies SecureScan's own UI. | No product quality adapter, language matrix or maintainability evidence. |
| E03 | Build Intelligence | Documented only. `backend/build.sh` and Dockerfiles build SecureScan. | No isolated assessment of an imported application's build. |
| E04 | Runtime Intelligence | Absent. `app/api/v1/health.py` exposes SecureScan health. | Target app telemetry, exceptions, resource baselines and startup classification. |
| E05 | Functional Testing | Documented only. Existing `backend/tests/` verifies SecureScan. | No imported-app test orchestration or browser journey evidence. |
| E06 | Static Security | Tested subset. `app/scanners/custom.py` fixture detectors passed. Semgrep/Bandit wrappers and `app/scanners/runner.py` are source evidence. | Pinned third-party binaries, sandbox behavior and performance not verified. |
| E07 | Dynamic Security | Implemented, Not Verified. `app/dast/pipeline.py`, `app/services/targets.py` and `app/workers/audit_worker.py`. Deployment path blocked. | Independent authorization and egress verification needed. Docker unavailable and configured dedicated worker module absent. |
| E08 | Auth & Authorization | Implemented, Not Verified. `app/authz/auth_session.py` and `matrix_engine.py`. | Target role coverage and runner controls unverified. The tested platform audit session boundary is separate. |
| E09 | API Assurance | Implemented, Not Verified. `app/scanners/api_security.py`, `app/services/api_discovery.py`, `api_inventory_exporter.py`. | Versioned contracts, scoped runtime checks, error and coverage evidence. |
| E10 | Credentials | Tested subset for redaction. `app/core/security.py`, `app/scanners/gitleaks.py`, `trufflehog.py`. | Pinned tool execution, full history, provider-approved health and rotation lifecycle not verified. |
| E11 | Supply Chain | Tested subset. `app/services/sbom.py` fixture output and `app/scanners/osv.py` missing-lockfile behavior passed. | Advisory freshness, signatures/provenance, full ecosystems and license obligations not verified. |
| E12 | Container & IaC | Tested subset. `app/scanners/iac_config.py` passed passive Docker/Compose, Kubernetes/Terraform, PaaS and workflow fixtures. | External adapter execution, image provenance and installed version coverage not verified. |
| E13 | Cloud Security | Tested subset limited to static IaC/PaaS configuration, `app/scanners/iac_config.py`. | No live cloud inventory, IAM assessment or provider scopes. |
| E14 | Domain & Transport | Implemented, Not Verified. `app/dast/tls_scanner.py`, `headers_cors.py`, `app/services/targets.py`. | No independent local validation of transport collection/verification in this phase. |
| E15 | AI Security | Tested subset. `app/scanners/ai_security.py` seeded and clean static fixtures and adapter metadata passed. | No approved runtime model evaluations, RAG boundary evidence or agent governance verification. |
| E16 | Database Assurance | Tested subset. `app/scanners/database_static.py` static fixtures passed. `database_runtime.py` source exists. | No scoped private datastore connector, live permissions, index/query inspection, backup or restore evidence. |
| E17 | Load & Capacity | Documented only. | Workload approval, quotas, cancellation, abort criteria and measured capacity absent. |
| E18 | Frontend Performance | Absent. Product UI build and asset size are baseline tooling evidence. | No target page Core Web Vitals collection or performance adapter. |
| E19 | Accessibility & Compatibility | Absent. `frontend/src` contains current UI. | No assessment engine, browser matrix or accessibility evidence. |
| E20 | Resilience & Recovery | Documented only. | No recovery assessment, fault injection, dependency failure or restore measurement. |
| E21 | External Services | Absent as an assessment. Selected integrations exist under `app/services/`. | No provider health inventory, expiry checks, usage limits or telemetry assessment. |
| E22 | DPDP & Privacy | Tested subset. `app/dpdp/`, `app/services/dpdp_controls.py`, and `policies/dpdp_*.yaml` cover selected personal data, consent, retention and readiness checks. | Legal source currency, organizational evidence, customer-data lifecycle and approval not verified. |
| E23 | Global Compliance | Tested subset for existing OWASP mappings, `policies/owasp_mappings.yaml` and `app/services/security_controls.py`. | Reviewed framework versions, applicability, evidence and manual review absent beyond documented baseline slices. |
| E24 | Financial & Operational Risk | Implemented, Not Verified. `app/services/risk_intelligence.py`, `penalties.py`, `app/api/v1/audits.py`. | Severity/coverage scoring and statutory ceiling logic exist. Financial assumptions, calibrated loss and uncertainty modeling absent. |

Python, JavaScript/TypeScript and selected Java patterns have source or fixture evidence for specific legacy checks. SQL and infrastructure formats have narrow rule coverage. Go tooling references in `tools.lock` supply inventory evidence only. Complete per-engine coverage for Python, JavaScript, TypeScript, Java, Go, C#, PHP, Ruby, Rust and C/C++ is Not Verified. No tested subset establishes language-wide support.

## Swarm specialist agents

Every A-ID is **Absent as a runtime agent**. The kit's agent registry and permissions are **Documented only**. A legacy functional analogue does not establish an agent implementation, scoped tasks, structured agent evidence, budgets, or evaluation.

| ID | Specialist | Baseline analogue or absence of related functionality |
|---|---|---|
| A01 | Master Orchestrator | `app/workers/audit_worker.py` fixed pipeline |
| A02 | Architecture | `app/services/github_import.py` framework hints, `app/services/attack_surface.py` visualization data |
| A03 | Repository Intelligence | `app/services/github_import.py`, `repo_upload.py` |
| A04 | Threat Modeling | Parent repository `docs/threat_model.md` is a static document |
| A05 | Code Intelligence | `app/scanners/custom.py` |
| A06 | Build & Runtime | No installed product analogue |
| A07 | Functional Testing | SecureScan's own test suite only |
| A08 | API Intelligence | `app/services/api_discovery.py`, `app/scanners/api_security.py` |
| A09 | Database Intelligence | `app/scanners/database_static.py`, `database_runtime.py` |
| A10 | Performance | No assessment implementation found |
| A11 | Accessibility & UX | No assessment implementation found |
| A12 | Application Security | `app/scanners/`, `app/dast/`, `app/services/ai_analyst.py` |
| A13 | Authentication & Authorization | `app/authz/`, `app/core/session.py` |
| A14 | Credential Intelligence | `app/scanners/gitleaks.py`, `trufflehog.py` |
| A15 | Supply Chain | `app/scanners/osv.py`, `app/services/sbom.py` |
| A16 | Cloud & Infrastructure | `app/scanners/iac_config.py` |
| A17 | AI Security | `app/scanners/ai_security.py` |
| A18 | Privacy & DPDP | `app/dpdp/`, `app/services/dpdp_controls.py` |
| A19 | Regulatory Compliance | `app/services/policy_loader.py`, `policies/` |
| A20 | Financial Risk | `app/services/risk_intelligence.py`, `penalties.py` |
| A21 | Correlation | `app/services/attack_chains.py`, `finding_engine.py` |
| A22 | Remediation | `app/services/remediations.py`, `fix_pack.py`, `ai_explain.py` |
| A23 | Independent Verification | No independent verification workflow found |
| A24 | Assurance & Reporting | `app/reporting/`, `app/cli/ci_gate.py` |

## Subsystems and governance

| Requirement | Classification | Evidence and residual scope |
|---|---|---|
| PR-01 Inspect | Tested subset | E01–E24 above. Shared runner/evidence contract, coverage and retests incomplete. |
| PR-02 Swarm | Documented only | A01–A24 above. Deterministic explanations and an injected mockable provider do not establish a model gateway. |
| PR-03 Atlas | Implemented, Not Verified | Attack surface, endpoint models and finding correlation exist. Atlas code index, typed edges, graph retrieval and lineage absent. |
| PR-04 Compliance | Tested subset | DPDP and OWASP mapping fixtures. Framework completeness and governance open. |
| PR-05 Risk | Implemented, Not Verified | Existing scoring and ceiling estimates. Scenario-based operational and financial loss absent. |
| PR-06 Resolve | Tested subset, integration blocked | Report/fix-pack response and advisory content tested. Credentialed PR branch synthesizes success locally. Independent verification absent. |
| PR-07 Sentinel | Implemented, Not Verified | Scan comparisons, scheduler change-detection code and HMAC webhook helper. No recurring trigger wiring found. |
| PR-08 Gateway | Implemented, Not Verified | `app/cli/ci_gate.py` and GitHub workflow are source evidence. Multi-domain mandatory outcomes, exception governance and CI runtime unverified. |
| PR-09 Modes | Tested subset | Seven-mode crosswalk below. |
| PR-10 Editions | Blocked | Deployment crosswalk below. |
| PR-11 Identity/data governance | Tested subset | Legacy audit session/API checks, schema checks and redaction. OIDC/MFA, org/project RBAC, vault, artifact ACLs, retention policy, immutable audit and restore unresolved. |
| Universal Evidence Engine | Tested subset | `app/models/models.py`, `app/schemas/evidence.py`, `app/services/normalization.py` and exporters. Provenance, immutable artifacts, engine coverage and verification states need unified contracts. |
| FRD UI and workflows | Tested subset | UI type-check and build and selected backend integrations passed. Installed nine routes are listed in the baseline. Production user journeys and target dashboards remain unverified or absent. |

## Seven assessment modes

| Mode | Classification | Baseline and missing evidence |
|---|---|---|
| Public Website Scan | Implemented, Not Verified | Target and transport primitives exist. Distinct passive public profile, boundaries and report need validation. |
| Verified Website Scan | Blocked | Verification/scope/consent and runtime pipeline in code. Isolated execution and full mode unverified. |
| Repository Scan | Tested subset | Repository registration, audit API with worker mocked, passive scanner fixtures. ZIP/folder ingest, live GitHub import and pinned end-to-end worker run unverified. |
| Private Infrastructure Scan | Documented only | Dedicated private runner and scoped private connectors absent. |
| Full Application Assurance | Documented only | No mode combining repository, runtime, private connectors, functional evidence and governance. |
| Compliance Assessment | Tested subset | Selected static DPDP and OWASP checks. Multi-framework and organizational evidence workflows incomplete. |
| Continuous Assurance | Implemented, Not Verified | Comparison, schedule service, webhook helper and CI command. Persistent schedules, telemetry, monitored credentials and alerts unverified or absent. |

## Thirteen framework categories

| Category | Classification |
|---|---|
| India DPDP Act/Rules | Tested subset of local policy timing, readiness, evidence heuristics and safeguards. Official-source and legal review pending. |
| CERT-In directions | Documented only. No applicable implemented pack identified. |
| OWASP ASVS | Tested subset of repository mapping and coverage. ASVS 5.0 alignment and completeness unverified. |
| OWASP Top 10 | Tested subset of existing control mappings. Full versioned pack unverified. |
| OWASP API Security Top 10 | Tested subset of policy mapping. Runtime and full controls unverified. |
| OWASP LLM guidance | Tested subset of static rules and adapter metadata. Full policy/runtime evaluation unverified. |
| GDPR | Documented only. No implemented pack identified. |
| ISO 27001 | Documented only. No implemented pack identified. |
| SOC 2 | Documented only. No implemented pack identified. |
| NIST CSF | Documented only. No implemented pack identified. |
| PCI DSS | Documented only. Payment data detection by the DPDP scanner is unrelated to pack completeness. |
| HIPAA | Documented only. No implemented pack identified. |
| CCPA/CPRA | Documented only. No implemented pack identified. |

## Three deployment editions

| Edition | Classification | Baseline and delivery gap |
|---|---|---|
| Community | Blocked | Local launchers/Compose, sample policies and local SQLite evidence. Reproducible complete stack, local inference, isolation and redistribution review outstanding. |
| Managed Cloud | Blocked | `render.yaml` and frontend hosting examples exist. No verified managed worker separation, paid-service provisioning, multi-tenant operations or readiness evidence. |
| Enterprise/Private | Documented only | SSO, customer inference/storage, private connectors, air-gap packaging and enterprise operational governance absent. |

## Phase 01.2 tool inventory

This inventory updates the historical source audit for the remediation worktree. No external scanner earned a verified execution status in this phase. Active runtime and provider-written PRs remain blocked.

| Manifest tool | Classification | Evidence boundary |
|---|---|---|
| Semgrep | Implemented but unverified | External SAST wrapper; built-in fallback now distinct |
| Gitleaks | Implemented but unverified | Managed receipt required; built-in secret fallback remains |
| TruffleHog | Partially implemented | External adapter plus explicit internal history contributors; provider verification disabled |
| OSV-Scanner | Partially implemented | External adapter plus attributed built-in advisory resolution |
| Trivy | Not implemented | No dedicated adapter |
| Syft | Not implemented | Internal SBOM generation is separate |
| Bandit | Implemented but unverified | External adapter and separate built-in patterns |
| Checkov | Not implemented | Built-in IaC scanner supplies separate checks |
| Hadolint | Not implemented | Built-in Dockerfile checks are separate |
| zizmor | Not implemented | Built-in workflow checks are separate |
| actionlint | Not implemented | No dedicated adapter |
| Retire.js | Not implemented | No dedicated adapter |
| pip-audit | Not implemented | No dedicated adapter |
| eslint-plugin-security | Not implemented | No dedicated adapter |
| gosec | Not implemented | No dedicated adapter |

Results are recorded in the [remediation report](../phase-reports/PHASE_01_REMEDIATION.md).

## Phase 01.2B verification delta

Gitleaks 8.21.2 and TruffleHog 3.88.3 moved from unverified distribution to **verified standalone clean-fixture smoke**. Verified scope covers official archives and the two offline executions. It does not award complete engine or application-worker acceptance. Six optional/required published hashes were reconciled. OSV-Scanner, Trivy and zizmor remain unresolved at the asset/digest level. Only Gitleaks and TruffleHog are selected by default in the managed standalone installer. Dynamic assessment remains blocked pending Phase 03. GitHub creation remains unavailable pending Phase 13.

The [completion report](../phase-reports/PHASE_01_REMEDIATION_COMPLETION.md) records exact evidence boundaries.

## Final baseline validation update

| Existing capability | Final independent verification |
|---|---|
| Static assessment dispatch | Enabled with an isolation blocker. Live end-to-end execution unverified. |
| Dynamic and runtime database assessment | Defensive refusals passed. Runtime capability unavailable. |
| Repository and artifacts | Local Git fixtures and scoped API checks passed. Arbitrary provider access and full browser flows unverified. |
| Scanner tooling | Gitleaks and TruffleHog standalone fixtures verified. OSV-Scanner, Trivy and zizmor external execution unverified. Run-level attribution and aggregate completeness remain open. |
| PDF and evidence | ReportLab and API fixture evidence passed. Native Windows WeasyPrint unavailable, and legacy Finding Detail provenance needs correction. |
| Persistence and queue | PostgreSQL and Redis/RQ control-plane checks passed. SQLite rejected downgrade can partially apply. |
| Frontend | Type-check and production build passed. Browser end-to-end unverified. |

[Final acceptance evidence](../phase-reports/PHASE_01_FINAL_ACCEPTANCE.md) | [Deferral register](DEFERRED_CAPABILITIES_REGISTER.md)

## Phase 01.5 baseline capability states

- **Assessment intake and source upload.** Unavailable by server policy before source acquisition. Repository registration metadata and existing authorized history remain readable.
- **Static, active and runtime database execution.** Unavailable. Verified isolation and authorized runner lifecycle remain Phase 03 and later engine gates.
- **CI gate and reporting.** Persisted mandatory coverage is required. Incomplete and historical evidence cannot pass CI. Unknown scanner provenance remains unknown.
- **Migrations and readiness.** SQLite and PostgreSQL online round-trips and rollback protection verified. Liveness, dependency readiness and assessment availability are distinct.
- **Frontend.** The submission action follows server capability. Evidence and partial coverage are explicitly labeled.

[Execution boundary](ASSESSMENT_EXECUTION_BOUNDARY.md) | [Closure register](FR_BLOCKER_CLOSURE.md)

## Phase 01.7 capability update

Untrusted execution and ingestion remain unavailable. Historical DPDP reads use stored results; absent source-derived evidence is explicitly unavailable. The CI gate uses scoped mandatory evidence. Historical scanner completion is shown as historical. Full SBOM, dependency resolution and external scanner acceptance remain future work. [Source inventory](SOURCE_ANALYSIS_ENTRYPOINT_INVENTORY.md)
