# DEBT.md — non-blocking maintenance debt (never silently dropped)
| ID | Item | Owner WO | Reason not blocking | Target |
|---|---|---|---|---|
| D-01 | anyio BlockingPortal warning (x1) | 02.8 | Fixed in 02.8 (`starlette==0.49.1`, `anyio==4.12.1`) | fixed |
| D-02 | Pydantic deprecations (x4) | 02.8 | Fixed in 02.8 (`ConfigDict` in `target.py`) | fixed |
| D-03 | Starlette TestClient per-request cookie warnings (x25: 13 RBAC + 12 session) | 02.8 | Fixed in 02.8 (`Cookie` header in tests) | fixed |
| D-04 | `-W default` ResourceWarnings (`SpooledTemporaryFile`, `MemoryObjectReceiveStream`) & `pytest-asyncio` | 02.8 | Fixed in 02.8 (ASGI middleware + `form.close()` + `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`) | fixed |
| D-05 | WO-02.6 review MINORs: `org_admin` in `WorkspacePage.tsx` `PROJECT_ROLES`, full `openapi.generated.ts` adoption in `api.ts`, `react-router` major upgrade (`ISS-003`) | 16 | non-blocking | clean up in WO-16 |
| D-06 | WO-02.7 review MINORs: `targets.py` `record_consent` `payload.user_id` override for OIDC callers; PostgreSQL migration 014 parity deferred where local Postgres is absent | 02.8 / 17 | non-blocking | verify in WO-02.8 / WO-17 |
| D-07 | WO-02.8 review MINORs: sync `backend/requirements.windows.lock` and re-audit `ISS-002` (`weasyprint`, `pytest`) | 17 | non-blocking | refresh lockfile in WO-17 |
