# DEBT.md — non-blocking maintenance debt (never silently dropped)
| ID | Item | Owner WO | Reason not blocking | Target |
|---|---|---|---|---|
| D-01 | anyio BlockingPortal warning (x1) | 02.8 | test-infra only | fix properly |
| D-02 | Pydantic deprecations (x4) | 02.8 | no behaviour change | migrate to v2 idioms |
| D-03 | Starlette TestClient per-request cookie warnings (x25: 13 RBAC + 12 session) | 02.8 | test-infra only | per-client cookies |
