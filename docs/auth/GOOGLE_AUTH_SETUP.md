# Google Authentication Setup (OIDC)

Google sign-in uses OpenID Connect (`https://accounts.google.com`) with Authorization Code + PKCE (`S256`), `state`, `nonce`, and verified `id_token` signature validation. Only `openid email profile` scopes are requested.

## 1. Create Google OAuth Client Credentials

1. Open Google Cloud Console -> **APIs & Services** -> **Credentials**.
2. Create an **OAuth client ID** of type **Web application**.
3. Add authorized redirect URI:
   - Local development: `http://localhost:8000/api/v1/auth/google/callback` (or your `AUTH_CALLBACK_BASE_URL` + `/api/v1/auth/google/callback`)
   - Production: `https://<your-api-domain>/api/v1/auth/google/callback`

## 2. Configure Environment Variables

```env
GOOGLE_AUTH_ENABLED=true
GOOGLE_CLIENT_ID=<your-google-client-id>
GOOGLE_CLIENT_SECRET=<your-google-client-secret>
GOOGLE_AUTO_PROVISION_USERS=true
```

## 3. Verification Status

- Automated backend integration tests (`backend/tests/integration/test_multi_provider_auth.py`) verify Google OIDC discovery, PKCE `S256`, `state`/`nonce` validation, signed RSA `id_token` verification, and account provisioning using a deterministic mock RS256 IdP.
- Live Google sign-in requires external `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` credentials (`CONFIGURATION_REQUIRED`).
