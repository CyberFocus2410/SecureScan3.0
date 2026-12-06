# Session Security Architecture (Phase 02.3)

**Status:** `IMPLEMENTED` (`012_authenticated_sessions`)  
**ORM Models:** `AuthenticatedSessionModel`, `SessionAuditEventModel` (`backend/app/models/platform.py`)  
**Services & Dependencies:** `backend/app/auth/session_service.py`, `backend/app/auth/session_deps.py`

---

## 1. Opaque Credential & Persistence Design

- **Entropy & Storage:** Session credentials and synchronizer CSRF tokens are generated with `secrets.token_urlsafe(32)` (`>=256` bits). Only SHA-256 digests (`credential_hash`, `csrf_token_hash`) are stored in `authenticated_sessions`. Raw credentials are never stored in the database, returned in JSON responses, or written to audit logs.
- **Lifetime Controls:**
  - `idle_expires_at`: Sliding window (`SESSION_IDLE_TTL_SECONDS=1800`), clamped so it never exceeds `absolute_expires_at`.
  - `absolute_expires_at`: Hard ceiling (`SESSION_ABSOLUTE_TTL_SECONDS=28800`), never extended on renewal or activity.
- **Cookie Security:**
  - Production cookie name: `__Host-securescan_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain`).
  - Isolated `development`/`test` HTTP localhost name: `securescan_session` (`HttpOnly`, `SameSite=Lax`, `Path=/`, no `Domain`).
- **CSRF & Origin Defense:** State-changing cookie-authenticated endpoints (`POST /auth/session/renew`, `POST /auth/logout`, `POST /auth/sessions/{id}/revoke`, `POST /auth/sessions/revoke-all`) require both a validated `Origin`/`Referer` against `SESSION_TRUSTED_ORIGINS`/`CORS_ORIGINS` (ignoring `X-Forwarded-*` headers) and a constant-time `X-CSRF-Token` match against `csrf_token_hash`.
- **Legacy Isolation:** Legacy anonymous `X-Session-ID` capabilities are never promoted to authenticated sessions and never grant access to authenticated resources (and vice versa).
