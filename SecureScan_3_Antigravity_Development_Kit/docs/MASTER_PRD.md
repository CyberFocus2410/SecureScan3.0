# Master Prd

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Actors: owner, developer, auditor, reviewer, organization admin, private runner. Owner authorizes assets; developer reviews fixes; reviewer approves exceptions; auditor reads scoped evidence. Public visitors only receive bounded observable checks. Full assurance requires repo, authorized environment and applicable connectors.
Requirements PR-01 through PR-08 correspond to Inspect, Swarm, Atlas, Compliance, Risk, Resolve, Sentinel and Gateway respectively; each must expose real persisted results and limitations. PR-09 supports all seven modes; PR-10 supports all three editions; PR-11 enforces tenant and data governance. Success is release readiness within scope, not immunity from incidents. Non-goals: unrestricted scanning, automatic certification, guaranteed zero-cost cloud compute. Release scope is all 24 engines and agents, with a published capability matrix by language and provider.

## Governing blueprint extracts

### Product vision

SecureScan will investigate source code, dependencies, deployed infrastructure, runtime behavior, databases, APIs, security, performance, privacy obligations and financial risks. It will understand, detect, investigate, validate, resolve and protect throughout the software lifecycle. It must determine whether applications build and function, whether controls and integrations work, whether capacity meets expected demand, whether credentials are protected, whether regulatory obligations have supporting evidence, and whether fixes preserve behavior. The output is a production-readiness decision within an explicitly assessed scope, not a guarantee.

### Eight product subsystems

| Subsystem | Responsibility |
|---|---|
| Inspect | Technical assessment engines |
| Swarm | Autonomous specialist AI investigation |
| Atlas | Application architecture and evidence graph |
| Compliance | Privacy and regulatory intelligence |
| Risk | Financial and operational risk quantification |
| Resolve | Proposed fixes and independent verification |
| Sentinel | Continuous monitoring and regression detection |
| Gateway | Release decisions and CI/CD gates |

All eight share one dashboard, evidence model, authorization layer and project lifecycle.

### Existing baseline and migration

| Existing documented component | Target action |
|---|---|
| React frontend and FastAPI backend | Retain and expand incrementally |
| Existing static and runtime security scanners | Audit, retain and standardize |
| Custom AST analysis | Expand into repository intelligence |
| OWASP mapping and DPDP readiness | Versioned policy packs and complete privacy subsystem |
| Database configuration inspection | Add authorized live connectors |
| Secret detection | Add credential lifecycle intelligence |
| Evidence states and cross-engine correlation | Universal evidence engine and Atlas |
| Docker isolation | Harden and separate execution workers |
| Advisory remediation and AI explanations | Swarm and independently verified patches |
| PDF/JSON reports | Interactive evidence and executive reporting |

New infrastructure includes build execution, functional testing, performance engineering, private connectors, financial risk, monitoring and verified remediation. Preserve working functionality until replacements pass regression tests.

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

### Deployment editions and cost

| Edition | Deployment |
|---|---|
| Community | Local-first, self-hosted scanners, local AI, DPDP policy packs and user-provided compute |
| Managed Cloud | Public dashboard, managed isolated workers, inference, schedules, teams and quotas; funded compute |
| Enterprise/Private | Private connectors, customer inference and evidence storage, SSO, governance, restricted/air-gapped options |

Zero additional software spending is possible for development using local Vite/FastAPI/PostgreSQL/Redis/Ollama, local workers and object storage, Prometheus/Grafana and available GitHub CI allowances. Public unlimited AI inference and concurrent scanning cannot sustainably be guaranteed free. Separate heavy execution from lightweight frontend hosting.

### Locked target scope

8 subsystems • 24 assessment modules • 24 logical agents • 7 assessment modes • 13 framework categories • 3 deployment editions • 18 development phases • 22 engineering specifications.

**Understand every layer. Investigate every finding. Verify every correction.**

The proposed differentiator is cross-domain application assurance through a shared evidence graph and independently verified remediation lifecycle. Superiority over commercial products must be demonstrated through comparative benchmarks, not asserted. The first engineering task remains a fresh implementation-level audit of the existing repository.

### Reference starting points

- SecureScan repository: https://github.com/CyberFocus2410/SecureScan
- MeitY: https://www.meity.gov.in/ (verify official DPDP notifications and rules)
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- OWASP Benchmark: https://owasp.org/projects/benchmark/
- OpenHands: https://github.com/OpenHands/OpenHands
- gVisor: https://gvisor.dev/
- k6: https://grafana.com/docs/k6/latest/
