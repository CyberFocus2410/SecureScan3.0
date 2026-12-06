# Phase 02.3R — Security Verification Evidence

**Candidate Digest:** `e5a8b2007d9dbf2a9bb91b042bcaaf3392ab8e10f24aad7ce6f77fcc2946d528` (`12` paths)  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `d6f1642b66bf72cb4888ffe5e6691fdc835b4856`

---

## 1. PostgreSQL 16 Concurrency, CSRF, Origin & Lifecycle Probes (`probe_session_security.py`)

- **Command:** `..\.venv\Scripts\python.exe "<scratch>\probe_session_security.py"` against `postgres:16-alpine` (`securescan-phase023r-pg`, migration `012_authenticated_sessions`)
- **Exit Code:** `0`
- **Observed Results (`PG_SESSION_SECURITY_PROBES_OK ['REJECTED', 'OK'] ('LOGOUT_OK', 'RENEW_REJECTED')`):**
  - `SUSPENDED` and `PENDING` users rejected (`403`) on session issuance.
  - Raw session credentials (`>=256`-bit) and CSRF tokens absent from `SessionAuditEventModel` rows.
  - Legacy `X-Session-ID` rejected (`401`) on `/api/v1/auth/me`.
  - Cross-session CSRF token (`s2.csrf_token` on `s1` cookie) rejected (`403`).
  - Missing `Origin` and `Referer` rejected (`403`); valid `Referer` accepted (`200`); stale CSRF rejected (`403`) after rotation.
  - PostgreSQL 16 concurrent renewal across separate connections: `['REJECTED', 'OK']`.
  - PostgreSQL 16 concurrent logout + renewal: revoked session cannot be resurrected.

---

## 2. Warning Disposition (`17` Warnings in Full Safe Suite)

- `1` warning (`starlette/testclient.py:40`): `BlockingPortal` deprecation (carried-forward Phase 01 baseline).
- `4` warnings (`pydantic/_internal/_config.py:295`): `ConfigDict` deprecation (carried-forward Phase 01 baseline).
- `12` warnings (`tests/integration/test_session_lifecycle.py` via `starlette/testclient.py:484`): `Setting per-request cookies=<...> is being deprecated` — test-client API deprecation only; **zero** security, transaction, concurrency, or correctness impact.
