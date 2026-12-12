# WP-05 — Autonomous AI Swarm Architecture

**Work Package:** WP-05 (Autonomous AI Swarm, Model Gateway and Evidence-Driven Multi-Agent Intelligence)  
**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Accepted Base:** `ef7adbef08527c5597e348949b4f215a302ed513` (`WP04_ACCEPTED_RESTRICTED_ENGINEERING_ASSURANCE`)

## 1. Architecture Overview

WP-05 extends SecureScan 3.0's existing WO-06 Swarm foundation (`backend/app/swarm/`, `agent-registry/agents.json`, `SwarmTaskModel`, `SwarmApprovalModel`, `SwarmPage.tsx`) into a bounded, evidence-driven, model-assisted multi-agent investigation system without creating a parallel framework or weakening any WP-01–WP-04 security boundary.

### Core Modules
- `backend/app/swarm/registry.py` & `agent-registry/agents.json`: Authoritative 24-agent registry (`A01`–`A24`) with least-privilege `AgentPermissionProfile` and `AgentQuotaProfile`.
- `backend/app/swarm/contracts.py`: Strict Pydantic v2 input/output contracts (`ConfigDict(extra="forbid")`, nonce-fenced `UntrustedContextBlock`) for all 24 agents.
- `backend/app/swarm/llm.py`: Shared provider-neutral Model Gateway (`OpenAICompatibleBackend`, `ModelRouter`, `RoutingPolicy`, `probe_ollama_readiness`, `list_provider_readiness`, `MockModelBackend` explicit-only).
- `backend/app/swarm/gateway.py`: `ToolPermissionGateway`, `SwarmQuotaManager`, kill-switch, and untrusted-input wrapping.
- `backend/app/swarm/context_memory.py`: Tenant-verified `prepare_agent_context()`, relational `SwarmMemoryStore` (`current_run` vs `historical`), and `SwarmCommunicationBus`.
- `backend/app/swarm/intelligence.py`: Adaptive A01 Master Orchestrator, `SwarmResourceGovernor` (atomic reservations), narrow typed `execute_typed_swarm_tool()`, A21 correlation, A23 independent verifier, A22 remediation proposals, A24 evidence-backed reporter, and durable lease-fenced Swarm run lifecycle.
- `backend/app/api/v1/platform.py`: Tenant-scoped Swarm APIs (`GET /platform/swarm`, `GET /platform/swarm/providers`, `POST /platform/swarm/runs`, `GET /platform/swarm/runs`, `GET /platform/swarm/runs/{run_id}`, `POST /platform/swarm/runs/{run_id}/cancel`).
- `frontend/src/pages/Platform/SwarmPage.tsx`: Live provider readiness, run launch/cancel controls, validated DAG, A23 verification outcomes, resource usage, and 24-agent governance registry.

## 2. Mandatory Subsystem Invariants Enforced

1. **Model output is untrusted input** — validated strictly via Pydantic/JSON schemas and bounded at `256 KiB` (`MAX_MODEL_OUTPUT_BYTES`).
2. **Models never establish authorization** — every run and typed tool invocation enforces `require_authorized` + tenant/project scope.
3. **Models never override capability restrictions** — E03–E05 (`H-015`) and offline advisory/CodeQL restrictions (`H-014`) remain fail-closed.
4. **Failed inference never becomes successful execution** — zero silent fallback from real model failure to `MockModelBackend`.
5. **Missing evidence never becomes a verified conclusion** — A23 deterministically rejects missing/nonexistent evidence (`INSUFFICIENT_EVIDENCE`).
6. **Tool execution requires deterministic policy admission** — narrow typed operations only (`ALLOWED_TYPED_SWARM_OPERATIONS`), zero shell/HTTP/SQL/write escape.
7. **Tenant ownership comes from authoritative execution context** — cross-tenant arguments and context requests are denied.
8. **Persistence requires valid lease fencing** — `lease_valid=False` raises `PermissionError("LEASE_FENCING_VIOLATION")` on runs, memory, and events.
9. **External data transfer requires explicit policy authorization** — `local_only_mode=True` by default, zero silent local-to-cloud fallback.
10. **Unavailable future engines remain unavailable** — no unavailable engine is activated.
