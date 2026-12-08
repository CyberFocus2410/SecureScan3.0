# Api Specification

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

All paths under /api/v1. JSON request/response schemas generated from Pydantic/OpenAPI. Authenticated requests scoped to tenant and project; create jobs returns 202 + job ID; list endpoints cursor paginated; errors use code, message, request_id and safe details. Use idempotency keys on job creation and approval actions; 401/403 for denied access (or 404 to prevent existence disclosure), 409 conflicts, 422 invalid input, 429 quotas. SSE events have monotonically increasing sequence, run_id, task_id, timestamp, state and redacted payload; support reconnect via Last-Event-ID. Validate target authorization server-side on every execution, not just creation. Contract tests cover cancellation, retries, pagination, auth, malformed input and streaming.

## Governing blueprint extracts

### Versioned API architecture

All endpoints use `/api/v1` prefix, with project permissions, validated inputs, quotas and audit logging.

| Method and path | Purpose |
|---|---|
| POST /projects | Register application |
| POST /projects/{id}/verify | Verify ownership |
| POST /assessments | Create assessment |
| GET /assessments/{id} | Status |
| GET /assessments/{id}/events | Stream execution events |
| POST /assessments/{id}/cancel | Cancel job |
| GET /findings | Query findings |
| GET /findings/{id}/evidence | Permitted evidence |
| GET /projects/{id}/graph | Application graph |
| GET /agents/runs | Agent activity |
| POST /performance/tests | Approved load test |
| POST /compliance/assessments | Compliance assessment |
| GET /compliance/frameworks | Available frameworks |
| POST /risk/scenarios | Financial scenario |
| POST /remediation/proposals | Patch proposal |
| POST /remediation/{id}/verify | Independent verification |
| POST /remediation/{id}/approve | Authorized approval |
| POST /release/evaluate | Release gates |
| GET /monitoring/health | Monitored health |
| GET /reports/{id} | Authorized report |
