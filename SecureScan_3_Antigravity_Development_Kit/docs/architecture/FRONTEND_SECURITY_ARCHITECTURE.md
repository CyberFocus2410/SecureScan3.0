# FRONTEND SECURITY ARCHITECTURE (PHASE 02.6)

## Scope
This document defines the frontend authentication, session, CSRF, origin-validation, and tenant-isolation architecture implemented in Phase 02.6 for SecureScan 3.0.

## Core Security Controls
1. **Cookie-Backed Server Sessions (`credentials: 'include'`)**
   - All authenticated API requests are sent with `credentials: 'include'` using HttpOnly, SameSite session cookies managed by the backend (`/api/v1/auth/*`).
   - Legacy `X-Session-ID` headers and `localStorage.getItem('securescan_session_id')` have been removed from the API client and all frontend pages.

2. **In-Memory Synchronizer CSRF Token**
   - `inMemoryCsrfToken` in `frontend/src/services/secureClient.ts` stores the CSRF token strictly in JavaScript memory (`setInMemoryCsrfToken`, `getInMemoryCsrfToken`, `clearSecurityClientState`).
   - CSRF tokens are never written to `localStorage`, `sessionStorage`, or cookies.
   - `X-CSRF-Token` is attached only to unsafe mutation methods (`POST`, `PUT`, `PATCH`, `DELETE`), never to `GET` requests.

3. **Trusted Origin & OIDC Redirect Validation**
   - `resolveTrustedApiBaseUrl()` permits relative `/api/v1`, `https://` origins, or `http://localhost` / `http://127.0.0.1` for local development. Untrusted schemes (`javascript:`, non-local `http://`) fail closed.
   - `isTrustedAuthorizationRedirect()` validates OIDC provider redirects before `window.location.assign(...)`.

4. **Session Expiry, Revocation, and Cache Purge**
   - Any `401` response in `secureRequest()` immediately clears `inMemoryCsrfToken` and triggers the registered unauthorized handler in `AuthContext`.
   - On `401` or explicit logout (`logoutSession()`, `revokeAllOwnSessions()`), `queryClient.clear()` clears all cached API data.

5. **Capability Honesty**
   - Assessment execution capabilities (`execution_capabilities()`) remain `UNAVAILABLE` in Phase 02.6; `HomePage`, `WorkspaceBar`, and `WorkspacePage` surface actual backend readiness without fabricating scores or scan progress.
