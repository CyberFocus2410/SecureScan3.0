# AUTHENTICATED API CLIENT CONTRACT (PHASE 02.6)

## Client Module
- Implementation: `frontend/src/services/secureClient.ts`
- Domain API wrapper: `frontend/src/services/api.ts`

## Request & Response Rules
1. **Transport & Credentials**
   - `secureRequest<T>(path, options)` always sets `credentials: 'include'`.
   - Supports `responseType: 'json' | 'text' | 'blob'` so authenticated report downloads (`downloadReportBlob`) use `secureRequest` instead of unauthenticated `<a href>` links.
2. **Mutation Protection**
   - Unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) attach `X-CSRF-Token` from `inMemoryCsrfToken`.
   - Mutations are never auto-retried (`retry: false` in `QueryClient` default options; no retry loop in `secureRequest`).
3. **Cancellation & Stale Request Prevention**
   - `secureRequest` forwards `AbortSignal` to `fetch()`.
   - `WorkspaceContext` provides `workspaceSignal` and aborts in-flight requests whenever organization or project selection changes.
4. **Error Normalization (`ApiError`)**
   - `401`: clears in-memory CSRF state, invokes `unauthorizedHandler`, throws `ApiError(401, ...)`.
   - `403`, `404`, `409`, `429`, `5xx`: throws sanitized `ApiError(status, code, message)` without leaking raw stack traces.
5. **New Backend Support Endpoints**
   - `GET /api/v1/auth/sessions`: lists only the authenticated principal's own sessions.
   - `GET /api/v1/organizations`, `GET /api/v1/organizations/{org_id}`: lists/fetches authorized organizations.
   - `GET /api/v1/organizations/{org_id}/projects`, `GET /api/v1/organizations/{org_id}/projects/{project_id}`, `GET /api/v1/organizations/{org_id}/projects/{project_id}/members`: lists/fetches authorized projects and memberships.
