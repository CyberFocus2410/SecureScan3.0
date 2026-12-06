# DEBT.md — non-blocking maintenance debt (never silently dropped)
| ID | Item | Owner WO | Reason not blocking | Target |
|---|---|---|---|---|
| D-01 | anyio BlockingPortal warning (x1) | 02.8 | test-infra only | fix properly |
| D-02 | Pydantic deprecations (x4) | 02.8 | no behaviour change | migrate to v2 idioms |
| D-03 | Starlette TestClient per-request cookie warnings (x25: 13 RBAC + 12 session) | 02.8 | test-infra only | per-client cookies |
| D-04 | `-W default` ResourceWarnings (`SpooledTemporaryFile` in `test_repo_upload.py`, `MemoryObjectReceiveStream` in `test_adapter_contracts.py`) & `pytest-asyncio` `asyncio_default_fixture_loop_scope` | 02.8 | test-infra only | close streams/files & set loop scope |
| D-05 | WO-02.6 review MINORs: `org_admin` in `WorkspacePage.tsx` `PROJECT_ROLES`, full `openapi.generated.ts` adoption in `api.ts`, `react-router` major upgrade (`ISS-003`) | 16 | non-blocking | clean up in WO-16 |
| D-06 | WO-02.7 review MINORs: `targets.py` `record_consent` `payload.user_id` override for OIDC callers; PostgreSQL migration 014 parity deferred where local Postgres is absent | 02.8 / 17 | non-blocking | verify in WO-02.8 / WO-17 |
