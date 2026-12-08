# Enterprise SSO Setup (OIDC)

Enterprise SSO (`enterprise_oidc`) supports Okta, Microsoft Entra ID, Auth0, Ping Identity, or any standards-compliant OpenID Connect provider with OIDC Discovery (`.well-known/openid-configuration`) and asymmetric JWKS signing (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`).

## Configuration

Preferred variables:

```env
ENTERPRISE_OIDC_ENABLED=true
ENTERPRISE_OIDC_ISSUER=https://idp.example.com/oauth2/default
ENTERPRISE_OIDC_CLIENT_ID=<client-id>
ENTERPRISE_OIDC_CLIENT_SECRET=<client-secret>
ENTERPRISE_OIDC_AUTO_PROVISION_USERS=false
```

Legacy Phase 02.2 `OIDC_*` variables (`OIDC_ENABLED`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URI`, `OIDC_AUTO_PROVISION_USERS`) remain supported as an automatic fallback when `ENTERPRISE_OIDC_ENABLED=false`.

## Redirect URI

Register `<AUTH_CALLBACK_BASE_URL>/api/v1/auth/enterprise_oidc/callback` with your Enterprise IdP (or `<OIDC_REDIRECT_URI>` for legacy `/api/v1/auth/oidc/callback`).
