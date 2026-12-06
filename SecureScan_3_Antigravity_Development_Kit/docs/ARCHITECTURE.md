# Architecture

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Use modular monolith control plane; separate isolated execution plane and private runner. Control plane owns authorization and job leases; workers receive signed short-lived scope-bound jobs, not unrestricted DB credentials. Artifact uploads use scoped URLs; events contain redacted metadata. Persist state before publishing events; use transactional outbox and idempotent consumers. Job state: queued → running → succeeded/failed/canceled/timed_out; heartbeat, lease expiry and retry cap. Choose one library per role after audit; record decisions in ADRs. Define health/readiness endpoints, versioned migration and rollback plans. Never move current folders solely to match blueprint.

## Governing blueprint extracts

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

### Backend architecture

Frontend/CLI → API gateway/auth/RBAC → project and authorization service → orchestrator and scheduler → isolated static, build, runtime, browser, API, database, load, cloud and private connector workers → evidence normalization → Swarm/Atlas/policy/risk/remediation/verification → PostgreSQL, artifact storage and Redis → monitoring, reporting and release gates. Maintain a modular monolith control plane with separated execution workers. Stream job events through SSE; support cancellation, retries and bounded resource usage.

### Technology stack

| Layer | Target selection |
|---|---|
| Frontend | React, Vite, TypeScript, Tailwind, shadcn/ui |
| Client state and data | Zustand, TanStack Query |
| Visualization | React Flow/Cytoscape.js, ECharts/Recharts |
| Backend | Python, FastAPI, Pydantic, SQLAlchemy, Alembic |
| Persistence | PostgreSQL, pgvector, S3-compatible storage (MinIO candidate) |
| Queue | Celery, Redis |
| AI | LangGraph, OpenHands SDK, Ollama, vLLM |
| Graph and policy | NetworkX, Python policy packs, OPA |
| Isolation and secrets | Rootless containers, gVisor/microVMs, OpenBao or managed vault |
| Identity and events | OIDC, SSE |
| Observability | OpenTelemetry, Prometheus, Grafana |
| Tests | k6, Playwright and engine registry tools |
| Infrastructure | Docker Compose, Terraform/OpenTofu, Kubernetes when justified |
| CI and exports | GitHub Actions, PDF, JSON, SARIF, CycloneDX |

Audit licenses, supported versions and compatibility before selection. Do not install redundant technologies without justification.

### Target repository structure

```text
SecureScan/
  frontend/src/{app,components,features,hooks,services,stores,types}/
  backend/app/{api,auth,core,models,schemas,services,authorization,
               orchestrator,evidence,integrations,events}/
  backend/migrations/
  engines/{repository,code_quality,build,runtime,functional,sast,dast,
           authorization,api,credentials,supply_chain,container_iac,
           cloud,transport,ai_security,database,load_testing,
           frontend_performance,accessibility,resilience,external_services}/
  swarm/{orchestrator,agents,prompts,schemas,task_graph,model_gateway,
         retrieval,permissions,tool_registry}/
  atlas/{graph_builder,code_index,dependency_graph,data_flow,correlation,graph_queries}/
  compliance/{dpdp,cert_in,gdpr,owasp,iso27001,soc2,pci_dss,hipaa,
              policy_engine,regulatory_updates}/
  risk/{financial,operational,regulatory,scenario_analysis}/
  resolve/{patch_generation,patch_validation,regression_testing,verification,pull_requests}/
  sentinel/{uptime,telemetry,dependency_monitor,credential_monitor,regulatory_monitor,alerting}/
  gateway/{release_policies,readiness,ci_integrations}/
  workers/{static,build,runtime,browser,performance,private_connector}/
  policies/
  infrastructure/{docker,terraform,kubernetes,observability}/
  tests/{unit,integration,e2e,security,compliance,agent_evaluation,fixtures}/
  benchmarks/ docs/ scripts/
  tools.lock  compose.yaml  SECURITY.md  LICENSE  README.md
```

Frontend features map to all navigation sections; agent directories map to all five groups. Migrate existing files incrementally.
