# Multi-Provider Authentication Architecture

SecureScan 3.0 authenticates users through four supported identity providers behind one unified authentication, session, CSRF, RBAC, and tenant-isolation pipeline:

1. **Google** (`google`, OIDC Authorization Code + PKCE `S256` + signed `id_token` + nonce + state)
2. **GitHub** (`github`, OAuth 2.0 Authorization Code + PKCE `S256`, identity-only scopes `read:user user:email`, transient access token discarded immediately)
3. **Enterprise SSO** (`enterprise_oidc`, OIDC Authorization Code + PKCE `S256`, backward-compatible with `OIDC_*` configuration)
4. **Keycloak** (`keycloak`, self-hosted/local OIDC Authorization Code + PKCE `S256`)

## Unified Control-Plane Pipeline

- **Provider Registry (`backend/app/auth/providers.py`):** Implements `AuthProviderContract` across all four providers and exposes availability via `GET /api/v1/auth/providers`. Unconfigured or disabled providers are rejected before initiating an auth transaction.
- **Transaction & Callback Engine (`backend/app/auth/multi_provider_service.py`):**
  - Stores PKCE verifier, hashed state, hashed nonce, `provider_name`, `intent` (`LOGIN` or `LINK`), `linking_user_id`, and `return_to` in `oidc_auth_transactions` (schema extended in Alembic migration `018_multi_provider_auth`).
  - Binds each transaction to an HttpOnly cookie (`__Host-securescan_oidc_tx` in production, `securescan_oidc_tx` in dev/test).
  - Enforces `tx.provider_name == provider_id` on callback to prevent provider mix-up attacks.
  - Marks transactions `CONSUMED` atomically to prevent replay.
- **Identity Mapping (`external_identities` + `users`):**
  - Resolves users strictly by `(issuer, subject)`.
  - Never auto-merges separate providers solely by email address.
  - Rejects `DISABLED` users on both login and account linking.
- **Server-Side Sessions & CSRF (`backend/app/auth/session_service.py`):**
  - Issues opaque server-side `AuthenticatedSessionModel` rows; raw session tokens and CSRF tokens are stored hashed in PostgreSQL/SQLite and sent via HttpOnly/SameSite cookies.
  - Frontend stores zero bearer/OIDC/access tokens in `localStorage` or `sessionStorage`.
- **Frontend Auth & Navigation (`frontend/src/`):**
  - `LoginPage.tsx` fetches `GET /api/v1/auth/providers` and groups providers into Individual Developers (Google, GitHub) and Enterprise & Self-Hosted (Enterprise SSO, Keycloak), disabling unconfigured providers.
  - `App.tsx` hides protected navigation links and `WorkspaceBar` when unauthenticated.
  - `LinkedIdentitiesSection.tsx` in `/workspace` and `/settings` allows viewing, linking, and unlinking identities while blocking removal of the final sign-in method.
