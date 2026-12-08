# Auth Provider Registry

Defined in `backend/app/auth/providers.py`.

## Registered Provider Identifiers (`AuthProviderId`)

| Provider ID | Display Name | Category | Protocol | Default State |
| :--- | :--- | :--- | :--- | :--- |
| `google` | Google | `individual` | OIDC (`https://accounts.google.com`) | Disabled (`GOOGLE_AUTH_ENABLED=false`) |
| `github` | GitHub | `individual` | OAuth 2.0 (`https://github.com`) | Disabled (`GITHUB_AUTH_ENABLED=false`) |
| `enterprise_oidc` | Enterprise SSO | `enterprise` | OIDC Discovery | Disabled (`ENTERPRISE_OIDC_ENABLED=false`, falls back to `OIDC_ENABLED`) |
| `keycloak` | Keycloak | `enterprise` | OIDC Discovery | Disabled (`KEYCLOAK_AUTH_ENABLED=false`) |

## Endpoints

- `GET /api/v1/auth/providers` (public): Returns `providers` array with `id`, `display_name`, `category`, `enabled`, `configured`, and `unavailable_reason`.
- `GET /api/v1/auth/{provider}/login` (public): Initiates login transaction for an enabled and configured provider; rejects unknown/disabled/misconfigured providers and unsafe `return_to` URLs.
- `GET /api/v1/auth/{provider}/callback` (public for `LOGIN`, requires active session for `LINK`): Completes verification, issues session or links identity, and redirects to sanitized `return_to`.
- `GET /api/v1/auth/identities` (authenticated): Lists linked `ExternalIdentityModel` rows for the current user.
- `GET /api/v1/auth/identities/{provider}/link` -> `POST /api/v1/auth/identities/{provider}/link` (authenticated + CSRF): Starts a `LINK` transaction bound to the current `user_id`.
- `POST /api/v1/auth/identities/{identity_id}/unlink` (authenticated + CSRF): Removes a secondary identity; returns `400 Bad Request` if it is the user's final sign-in identity.

Legacy `/api/v1/auth/oidc/login` and `/api/v1/auth/oidc/callback` routes remain intact for backward compatibility.
