# WP-05R — Security & Governance Verification Record

**Candidate:** `90af27a8aa911aac065e593a077ad9c027899e23`  
**Disposition:** `WP05_BLOCKED`

## 1. Verified Controls
- **Cross-Tenant Context & Memory Isolation:** `prepare_agent_context()` raises `TenantContextAccessError`, `SwarmMemoryStore.read()` returns `[]`, and `GET /api/v1/platform/swarm/runs` denies Tenant B (`404`) and unauthenticated (`401`).
- **Prompt Injection & Secret Redaction:** `wrap_untrusted_input()` neutralizes delimiter spoofing and scrubs secrets; `SwarmMemoryStore.write()` rejects forbidden control keys (`MEMORY_INJECTION_BLOCKED`).
- **Narrow Typed Tool Gateway:** Rejects `shell_exec`, cross-tenant arguments, wrong-agent allowlist invocations, and restricted E03–E05 (`ISOLATION_UNAVAILABLE`, `H-015`).

## 2. Demonstrated Security & Governance Blockers
- **BLOCKER-02 (RBAC Escalation on Start/Cancel):** Read-only `viewer` received `HTTP 200` on `POST /api/v1/platform/swarm/runs` and `POST /api/v1/platform/swarm/runs/{run_id}/cancel` because both paths only checked `Permission.PROJECT_READ`.
- **BLOCKER-03 (Budget Bypass):** `SwarmResourceGovernor.reserve_tokens(..., measured=False)` admitted `10/10` calls (`3,000` tokens) against `max_input_tokens=500`, and `model_driven` mode reserved tokens after inference instead of before.
- **BLOCKER-04 (Static Lease Boolean):** `plan_and_execute_swarm_run()` accepts immutable `lease_valid: bool` with no mid-run lease re-validation before committing subsequent steps/memory/report.
