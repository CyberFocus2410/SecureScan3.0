# Tool Integration Spec

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Adapter lifecycle: discover availability → validate config and scope → construct typed invocation → isolated execute → bounded parse → redact → normalize → persist. No arbitrary commands supplied by users or LLMs. Pin executable and image digests after verifying provenance; maintain tools.lock with license, source, version, checksum, update date and parser version. Scanner stdout/stderr bounded; distinguish exit-code meanings, timeout, parse error, no findings and partial coverage. Unit test parsers using sanitized fixtures and integration test actual pinned engines. Never fetch arbitrary templates or execute unreviewed repository scripts on the host.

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

### Backend architecture

Frontend/CLI → API gateway/auth/RBAC → project and authorization service → orchestrator and scheduler → isolated static, build, runtime, browser, API, database, load, cloud and private connector workers → evidence normalization → Swarm/Atlas/policy/risk/remediation/verification → PostgreSQL, artifact storage and Redis → monitoring, reporting and release gates. Maintain a modular monolith control plane with separated execution workers. Stream job events through SSE; support cancellation, retries and bounded resource usage.

### Production security

Mandatory controls: MFA, secure sessions, project/organization RBAC, tenant isolation, SSRF protection and DNS/egress restrictions, explicit scope authorization, disposable execution environments, CPU/RAM/storage/network/runtime budgets, archive validation and filesystem containment, short-lived scoped credentials, prompt-injection defenses, encryption, tamper-evident audit logs, rate limits and quotas, retention/deletion, pinned tool images, backup and verified restore. No host Docker socket in untrusted workers, raw secrets in reports or model prompts, unsafe fallback, unrestricted third-party scanning or automatic production patch deployment. Use read-only database connectors and synthetic staging data for mutation tests. Provider key verification requires permission and supported APIs. Load tests require verified ownership, approved endpoints and workload, independent traffic budgets, cancellation and abort thresholds; prefer staging.
