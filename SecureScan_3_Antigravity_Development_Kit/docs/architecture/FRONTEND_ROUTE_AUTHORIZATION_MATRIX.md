# FRONTEND ROUTE AUTHORIZATION MATRIX (PHASE 02.6)

## Route Guards (`frontend/src/App.tsx`)

| Route | Guard | Allowed State | Redirect / Behavior |
|---|---|---|---|
| `/login` | Public | Unauthenticated / Loading | Redirects to `/` (or `state.from`) if already authenticated |
| `/auth/callback` | Public | OIDC callback (`code`, `state`) | Exchanges `code`/`state` once, stores CSRF in memory, redirects to `/` |
| `/` | `ProtectedRoute` | Authenticated | Redirects to `/login` if unauthenticated; preserves `HomePage` SSR compatibility |
| `/workspace` | `ProtectedRoute` | Authenticated | Organization, Project, RBAC role admin, tenant dashboard, legacy claim |
| `/sessions` | `ProtectedRoute` | Authenticated | Own session inspection, renew, logout, self-revoke, revoke-all |
| `/audits/:auditId` | `ProtectedRoute` | Authenticated | Backend enforces tenant-scoped `404` on cross-tenant access |
| `/audits/:auditId/security` | `ProtectedRoute` | Authenticated | Backend enforces tenant-scoped `404` on cross-tenant access |
| `/audits/:auditId/dpdp` | `ProtectedRoute` | Authenticated | Backend enforces tenant-scoped `404` on cross-tenant access |
| `/audits/:auditId/report` | `ProtectedRoute` | Authenticated | Authenticated blob download via `downloadReportBlob()` |
| `/audits/:auditId/compare` | `ProtectedRoute` | Authenticated | Backend enforces same-tenant `404` on cross-tenant compare |
| `/compare` | `ProtectedRoute` | Authenticated | Authenticated compare view |
| `/findings/:findingId` | `ProtectedRoute` | Authenticated | Backend enforces tenant-scoped `404` |
| `/admin/tools` | `ProtectedRoute` | Authenticated | Diagnostics view with explicit `X-Admin-Token` header when provided |
| `*` | Fallback | Any | Redirects to `/` |

## Out-of-Scope Admin Actions
- Cross-user global session revocation is intentionally **not** exposed in the UI because no backend endpoint supports it.
- Destructive membership revocations and `Revoke All Own Sessions` require explicit inline confirmation.
