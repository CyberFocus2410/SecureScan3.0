# OIDC Authentication Architecture (Phase 02.2)

**Status:** `READY_FOR_INDEPENDENT_CLOSURE` (`02.2A`; durable session lifecycle deferred to `02.3`)  
**Selected Libraries:** `PyJWT==2.15.1` + `cryptography==51.0.1` (standard asymmetric JWT verification), `httpx==0.28.1` via `app.core.safe_fetch.safe_fetch_bytes` (DNS-pinned outbound transport)

---

## 1. Architecture Overview

SecureScan 3.0 implements **provider-independent OpenID Connect (OIDC) Authorization Code Flow with PKCE (`S256`)**, compatible with self-hosted Keycloak and any standards-compliant OIDC provider without vendor lock-in.

```text
Browser / Client
   │  1. GET /api/v1/auth/oidc/login?return_to=/dashboard
   ▼
FastAPI Control Plane (/api/v1/auth/oidc/login)
   │  - Validates return_to (relative path or allowlisted host)
   │  - Generates cryptographic state, nonce, PKCE verifier/S256 challenge, client binding secret
   │  - Persists SHA-256(state), SHA-256(nonce), SHA-256(binding) in oidc_auth_transactions
   │  - Sets HttpOnly SameSite=Lax binding cookie
   ▼
Returns authorization_url ──► OIDC Provider (e.g., Keycloak)
   │
   │  2. GET /api/v1/auth/oidc/callback?code=...&state=...
   ▼
FastAPI Control Plane (/api/v1/auth/oidc/callback)
   │  - Verifies HttpOnly binding cookie against client_binding_hash
   │  - Atomically consumes oidc_auth_transactions row (UPDATE ... WHERE status='PENDING' AND expires_at > now)
   │  - Exchanges code + code_verifier at trusted token_endpoint (no redirects, bounded size/timeout)
   │  - Verifies id_token via PyJWT + bounded JwksCache (strict alg allowlist, iss, aud, azp, exp, iat, nbf, sub, nonce)
   │  - Resolves UserModel strictly via ExternalIdentityModel(issuer, subject)
   │  - Rejects DISABLED / SUSPENDED / PENDING users and unapproved auto-provisioning
   │  - Produces AuthenticatedPrincipal (session_issued=False until Phase 02.3)
```

---

## 2. Separation of Concerns

1. **External Authentication (`oidc_verifier.py`):** Verifies cryptographic signature, provider issuer, audience, nonce, and token lifetime.
2. **Temporary Transaction State (`oidc_auth_transactions`):** Short-lived, DB-backed, single-use PKCE/state/nonce/client-binding state. Not an authenticated session.
3. **Internal Identity (`UserModel` + `ExternalIdentityModel`):** Decoupled from OIDC claims; resolved strictly by `(issuer, subject)`.
4. **Authenticated Principal (`AuthenticatedPrincipal`):** Derived exclusively from verified internal identity; never from caller headers or body.
5. **Durable Session Lifecycle (Phase 02.3):** Issuance, refresh, expiration, and revocation remain unimplemented in Phase 02.2; callback explicitly reports `session_issued: false`.
6. **Authorization & Execution (Phases 02.4 / 03):** Authentication grants zero organization/project memberships, zero admin roles, and zero assessment execution capabilities (`INV-01` preserved).
