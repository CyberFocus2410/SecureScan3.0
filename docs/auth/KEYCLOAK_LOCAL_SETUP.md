# Keycloak Self-Hosted & Local Setup

SecureScan includes a pre-configured Keycloak profile (`infrastructure/compose.yaml`, service `keycloak`, image `quay.io/keycloak/keycloak:26.0.7`) with realm import `infrastructure/keycloak/securescan-realm.json`.

## Realm & Client Defaults

- **Realm:** `securescan`
- **Client ID:** `securescan-web` (PKCE `S256` required)
- **Valid Redirect URIs:** `http://localhost:8000/api/v1/auth/keycloak/callback`, `http://127.0.0.1:8000/api/v1/auth/keycloak/callback`
- **Local Dev User:** `dev-analyst` (change credentials before any shared deployment)

## Starting Keycloak Locally

1. Start Docker Desktop / Docker Engine, then run:
   ```bash
   docker compose -f infrastructure/compose.yaml --profile auth up -d keycloak
   ```
2. Wait for healthcheck (`http://127.0.0.1:8080/health/ready`).
3. Configure SecureScan `.env`:
   ```env
   KEYCLOAK_AUTH_ENABLED=true
   KEYCLOAK_ISSUER=http://127.0.0.1:8080/realms/securescan
   KEYCLOAK_CLIENT_ID=securescan-web
   KEYCLOAK_CLIENT_SECRET=<client-secret-or-empty-for-public>
   KEYCLOAK_AUTO_PROVISION_USERS=true
   OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=true
   ```
4. Note: `infrastructure/compose.yaml --profile auth config -q` is validated; live container startup requires a running Docker daemon.
