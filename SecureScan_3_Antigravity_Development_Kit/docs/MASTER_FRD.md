# Master Frd

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Each E01–E24 requirement: accept project, revision, environment, scope and engine configuration; validate prerequisites; queue or mark unavailable; execute bounded adapter; persist observations, coverage and evidence; enable finding detail, retest and export. Each A01–A24 requirement: consume scoped task, retrieve approved context, produce structured results and citations, record model usage and uncertainty. Workflow acceptance: cancel an assessment and stop workers; retry without duplicating findings; reconnect SSE; deny cross-tenant reads; show missing connector as Not Verified. No simulated production data. Manual user journeys: onboard, connect, authorize, assess, review evidence, approve patch, retest, evaluate release, configure monitoring, delete project. Each flow requires positive, negative and permission tests.

## Governing blueprint extracts

### Complete assessment engine registry (24 modules)

| ID / module | Full functionality | Proposed tools |
|---|---|---|
| E01 Repository Intelligence | Frameworks, entry points, imports, calls and architecture | Tree-sitter, AST, Ripgrep |
| E02 Code Quality | Syntax, typing, dead code, duplication, complexity | Ruff, ESLint, mypy, TypeScript, Radon, Knip |
| E03 Build Intelligence | Dependencies, compilation, configuration, environment | Native build systems, isolated workers |
| E04 Runtime Intelligence | Exceptions, crashes, resource use, startup failures | OpenTelemetry, logs, profilers |
| E05 Functional Testing | Unit, integration, E2E and user journeys | Playwright, pytest, Vitest |
| E06 Static Security | Insecure patterns, data flows, framework risks | Semgrep, Bandit, licensed CodeQL use |
| E07 Dynamic Security | Authorized runtime security validation | ZAP, existing runtime engines |
| E08 Auth & Authorization | Sessions, account boundaries, roles, policies | Controlled fixtures, policy engine |
| E09 API Assurance | Inventory, schemas, contracts, errors, auth | Schemathesis, OpenAPI, Newman |
| E10 Credentials | Exposure, history, provider-authorized health and expiry | Gitleaks, TruffleHog, provider APIs |
| E11 Supply Chain | Vulnerabilities, provenance, SBOM, licenses | OSV, Syft, Grype, Trivy |
| E12 Container & IaC | Images, Dockerfiles, Kubernetes, Terraform | Trivy, Checkov, Hadolint |
| E13 Cloud Security | IAM, storage, resource configuration | Prowler, read-only provider APIs |
| E14 Domain & Transport | TLS, DNS, headers, certificates | TLS/DNS/HTTP analyzers |
| E15 AI Security | Prompt injection, RAG permissions, leakage, agent governance | Promptfoo, controlled evaluations |
| E16 Database Assurance | Permissions, encryption, queries, indexes, migrations, backups | Scoped private connectors |
| E17 Load & Capacity | Approved load, stress, spike, endurance and capacity | k6, Locust |
| E18 Frontend Performance | Core Web Vitals, assets, loading | Lighthouse |
| E19 Accessibility & Compatibility | Accessibility, browsers, responsive behavior | axe-core, Playwright |
| E20 Resilience & Recovery | Recovery, timeout handling, dependency failure, restore tests | Controlled staging fixtures |
| E21 External Services | Availability, expiry, integration failures, usage limits | Provider APIs, OpenTelemetry |
| E22 DPDP & Privacy | Personal data lifecycle and regulatory evidence | Versioned privacy policy engine |
| E23 Global Compliance | Applicable controls, evidence and manual reviews | Policy packs |
| E24 Financial & Operational Risk | Incident loss, downtime, statutory ceilings, remediation economics | Scenario analysis |

Target languages: Python, JavaScript, TypeScript, Java, Go, C#, PHP, Ruby, Rust and C/C++. Report coverage independently by language. Every engine must return actual execution results, versioned configuration, coverage, limitations, evidence, retest results and historical comparisons. Unsupported checks must never be reported as passed.

### SecureScan Swarm — all 24 agents

| ID / agent | Responsibility |
|---|---|
| A01 Master Orchestrator | Assessment planning, task dependencies, lifecycle coordination |
| A02 Architecture | Frameworks, services, boundaries and topology |
| A03 Repository Intelligence | Index, retrieve code, track changes |
| A04 Threat Modeling | Assets, trust boundaries, security requirements and scope |
| A05 Code Intelligence | Syntax, logic, types, maintainability and cross-file issues |
| A06 Build & Runtime | Installation, compilation, startup and runtime failures |
| A07 Functional Testing | Authorized test cases against expected behavior |
| A08 API Intelligence | Endpoints, schemas, contracts and integrations |
| A09 Database Intelligence | Models, configuration, query performance and permissions |
| A10 Performance | Capacity, bottlenecks and resource utilization |
| A11 Accessibility & UX | Browser errors, accessibility and frontend speed |
| A12 Application Security | Static and runtime security investigation |
| A13 Authentication & Authorization | Identity, sessions, roles and account boundaries |
| A14 Credential Intelligence | Exposure, permissions, expiry and rotation |
| A15 Supply Chain | Vulnerable packages, provenance, licensing and integrity |
| A16 Cloud & Infrastructure | Cloud, containers and deployment policies |
| A17 AI Security | LLM apps, tools, RAG and information boundaries |
| A18 Privacy & DPDP | Personal data flows, safeguards and organizational evidence |
| A19 Regulatory Compliance | Applicable versioned laws and standards |
| A20 Financial Risk | Loss scenarios, remediation costs and consequences |
| A21 Correlation | Related observations and likely root causes |
| A22 Remediation | Proposed patches and configuration corrections |
| A23 Independent Verification | Evidence validation and regression testing |
| A24 Assurance & Reporting | Reports, release blockers and limitations |

Groups: A01–A04 planning; A05–A11 engineering; A12–A17 cybersecurity; A18–A20 compliance and business; A21–A24 correlation and assurance. Agents share model infrastructure, not unrestricted privileges. The orchestrator builds a bounded dependency graph; specialists investigate relevant retrieved context; evidence and Atlas correlate findings; independent verification evaluates patches. No unlimited child agents, arbitrary shell execution or self-authorized testing.

### Seven assessment modes and workflow

| Mode | Input / scope |
|---|---|
| Public Website Scan | URL; limited publicly observable health, TLS, headers and notice |
| Verified Website Scan | Ownership and authorized scope; approved runtime, functional and load checks |
| Repository Scan | Authorized Git repo/upload; code, dependencies, credentials and architecture |
| Private Infrastructure Scan | Read-only scoped private connectors; databases and internal services |
| Full Application Assurance | Repository, deployment, connectors and evidence; all applicable modules |
| Compliance Assessment | Technical and organizational evidence, selected frameworks |
| Continuous Assurance | Connected repository/deployment; monitoring and release gates |

Workflow: create project → connect assets → verify scope → select policies → map architecture → plan tasks → run deterministic engines → specialist investigation → correlate and validate → assess compliance and risk → propose fixes → independently retest → release decision → continuous monitoring. URL-only access cannot verify internal databases, all credentials or organizational compliance.

### Complete frontend

Pages: Overview; Applications; Assessments; AI Swarm; Architecture/Atlas; Code Intelligence; Security; Dependencies; Credentials; Functional Testing; API Intelligence; Database; Performance; Infrastructure; AI Security; Compliance; Financial Risk; Remediation; Monitoring; Release Gates; Reports; Integrations; Settings. Include real execution progress, tool events, evidence viewer, scan history, graph explorer, personal data flows, agent activity, live approved load-test metrics, patch diffs, verification status, release blockers, organization management and retention settings. No simulated results in production.
