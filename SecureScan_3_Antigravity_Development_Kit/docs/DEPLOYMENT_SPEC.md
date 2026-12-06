# Deployment Spec

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Local-first Docker Compose with control plane, DB, broker, artifact store, local AI and separately isolated workers; no secrets in committed env files. Publish .env.example with placeholders. Private connector initiates authenticated outbound connection, scope-bound and read-only by default. Managed deployment separates worker pools and public API, provides resource quotas, encrypted persistence, backups, monitoring and incident runbook. Enterprise supports customer-managed inference/storage and SSO. Document install, upgrade, restore, teardown, license and cost assumptions. No paid provisioning without explicit approval; local development may use user compute.

## Governing blueprint extracts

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

### Deployment editions and cost

| Edition | Deployment |
|---|---|
| Community | Local-first, self-hosted scanners, local AI, DPDP policy packs and user-provided compute |
| Managed Cloud | Public dashboard, managed isolated workers, inference, schedules, teams and quotas; funded compute |
| Enterprise/Private | Private connectors, customer inference and evidence storage, SSO, governance, restricted/air-gapped options |

Zero additional software spending is possible for development using local Vite/FastAPI/PostgreSQL/Redis/Ollama, local workers and object storage, Prometheus/Grafana and available GitHub CI allowances. Public unlimited AI inference and concurrent scanning cannot sustainably be guaranteed free. Separate heavy execution from lightweight frontend hosting.
