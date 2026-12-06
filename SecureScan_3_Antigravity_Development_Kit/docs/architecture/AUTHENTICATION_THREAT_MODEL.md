# Authentication Threat Model (Phase 02.2)

**Scope:** OIDC configuration, Authorization Code + PKCE flow, JWKS/ID token verification, identity resolution, and `/api/v1/auth/oidc/*` endpoints.

---

## 1. Trust Boundaries

1. **Browser / Client <-> `/api/v1/auth/oidc/*`:** Untrusted inputs (`state`, `code`, `error`, `return_to`, cookies).
2. **Control Plane <-> OIDC Provider:** Outbound discovery, JWKS, and token exchange over TLS (`https://` required in production; explicit `localhost`/`127.0.0.1` HTTP fixture flag restricted to `development`/`test`).
3. **Database (`oidc_auth_transactions`, `users`, `external_identities`):** Concurrent multi-worker consistency boundary for single-use state consumption and identity uniqueness.

---

## 2. Threats & Mitigations

| Threat | Mitigation Implemented in Phase 02.2 |
|---|---|
| **Arbitrary Issuer / SSRF / Discovery Redirects / DNS Rebinding** | Exact `OIDC_ISSUER` configured server-side; shared `safe_fetch_bytes` (`safe_fetch.py`) rejects non-canonical numeric IPs (`decimal`/`hex`/`octal`), unwraps IPv4-mapped IPv6, resolves DNS & rejects private/loopback/metadata IPs (including mixed DNS), pins the validated IP at connection time while preserving `Host` and TLS `sni_hostname`, disables proxy env (`trust_env=False`) & redirects (`follow_redirects=False`), and enforces `256 KiB` / `5.0s` bounds. |
| **`alg=none` / Algorithm Confusion / Header Key Injection** | Explicit asymmetric `OIDC_ALLOWED_ALGORITHMS` (`RS256`, `ES256`, `PS256` default); `alg` checked before verification; `jku`, `x5u`, `jwk` JWT headers rejected. |
| **Access Token Presented as ID Token** | Rejects `typ` in `("at+jwt", "application/at+jwt")` and requires `nonce` match against transaction `nonce_hash`. |
| **Unknown `kid` Outbound DoS** | `JwksCache` enforces TTL (`300s`) and minimum refresh cooldown (`30s`) on unknown `kid`s. |
| **CSRF / Login Fixation / Callback Replay** | Cryptographic `state`, `nonce`, PKCE `S256`, and `HttpOnly` client-binding cookie (`client_binding_hash`); atomic SQL `UPDATE ... WHERE status='PENDING' AND expires_at > now` guarantees single-use consumption under concurrency. |
| **Open Redirect via `return_to`** | `return_to` validated via `is_safe_redirect_url(..., allowed_hosts=settings.OIDC_ALLOWED_RETURN_HOSTS)`. |
| **Account Takeover via Email Collision** | `get_user_by_external_identity` resolves strictly by `(issuer, subject)`; never matches or auto-links by email. |
| **Unapproved Auto-Provisioning / Privilege Escalation** | `OIDC_AUTO_PROVISION_USERS` defaults to `False` (fail closed); disabled/suspended/pending users rejected; no implicit org/project/admin roles granted. |
| **Token / Secret Leakage** | Client secrets and raw ID/access tokens are never logged or returned in API responses. |
