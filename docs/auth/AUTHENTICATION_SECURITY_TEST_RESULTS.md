# Authentication Security & Verification Results

Recorded on branch `feat/multi-provider-auth` (Alembic head `018_multi_provider_auth`).

## Provider Status Summary

| Provider | Status | Verification Scope |
| :--- | :--- | :--- |
| **Google (`google`)** | **Verified against mock RS256 OIDC IdP** (`CONFIGURATION_REQUIRED` for automated live Google login) | Backend integration suite verifies OIDC discovery, PKCE `S256`, `state`/`nonce` validation, signed `id_token` verification, and account provisioning. Live Google sign-in requires operator credentials and interactive browser consent. |
| **GitHub (`github`)** | **Verified against mock GitHub OAuth** (`CONFIGURATION_REQUIRED` for automated live GitHub login) | Backend integration suite verifies `read:user user:email` scopes, `safe_fetch_bytes` pinning, numeric `id` identity, verified primary email / null fallback, immediate access token discard, and refusal to auto-merge by email. |
| **Enterprise SSO (`enterprise_oidc`)** | **Verified against mock IdP** | Mock OIDC integration + 29-test Playwright E2E suite (login, cookie+CSRF session, rotation, workspace/audit-log, 25 pages + axe, logout). |
| **Keycloak (`keycloak`)** | **LIVE_VERIFIED** (pinned `quay.io/keycloak/keycloak:26.0.7@sha256:4388e2379b7e870a447adbe7b80bd61f5fbf04e925832b19669fda4957f05a81`) | Real Docker Keycloak container (`--profile auth`, `127.0.0.1:8080`) verified via Playwright browser login (`dev-analyst`) -> `/` dashboard -> replay rejection -> logout (`/api/v1/auth/me` 401) -> disabled-user rejection, plus backend integration suite. |

## Task 15 Test Mapping Matrix

| Security / Functional Case | Test ID(s) |
| :--- | :--- |
| Provider registry & availability reporting | `backend/tests/integration/test_multi_provider_auth.py::test_provider_registry_and_unconfigured_fail_closed` |
| Google OIDC flow (PKCE, state, nonce, ID token, claims) | `backend/tests/integration/test_multi_provider_auth.py::test_google_keycloak_and_enterprise_oidc_flows_and_security_guards` |
| GitHub OAuth identity-only (`read:user user:email`, no token leak, no email auto-merge) | `backend/tests/integration/test_multi_provider_auth.py::test_github_oauth_identity_no_token_leak_and_no_auto_merge_by_email` |
| Enterprise SSO (`enterprise_oidc` + legacy `OIDC_*` fallback) | `backend/tests/integration/test_multi_provider_auth.py::test_google_keycloak_and_enterprise_oidc_flows_and_security_guards`, `frontend/e2e/phase026.spec.ts` |
| Keycloak OIDC mapping & live container browser E2E | `backend/tests/integration/test_multi_provider_auth.py::test_google_keycloak_and_enterprise_oidc_flows_and_security_guards`, live Playwright run against `securescan-keycloak` |
| Invalid `state`, `nonce`, PKCE, expired, replay | `backend/tests/integration/test_oidc_authentication.py::test_oidc_pkce_flow_replay_concurrency_and_identity_resolution`, `backend/tests/integration/test_multi_provider_auth.py::test_google_keycloak_and_enterprise_oidc_flows_and_security_guards`, `test_auth_security_hardening_regressions` |
| Provider mix-up & RFC 9207 `iss` mismatch | `backend/tests/integration/test_multi_provider_auth.py::test_google_keycloak_and_enterprise_oidc_flows_and_security_guards`, `test_auth_security_hardening_regressions` |
| Invalid issuer / audience / algorithm / JWKS | `backend/tests/integration/test_oidc_authentication.py::test_oidc_token_verification_matrix`, `test_trusted_config_rejects_unsafe_urls_and_algorithms` |
| Duplicate identities & concurrent race uniqueness | `backend/tests/integration/test_oidc_authentication.py::test_oidc_pkce_flow_replay_concurrency_and_identity_resolution`, PostgreSQL 16 concurrent barrier test (`['IntegrityError', 'OK']`) |
| Account takeover via email / `email_verified` handling | `backend/tests/integration/test_multi_provider_auth.py::test_github_oauth_identity_no_token_leak_and_no_auto_merge_by_email` |
| Disabled user login & linking denial | `backend/tests/integration/test_multi_provider_auth.py::test_google_keycloak_and_enterprise_oidc_flows_and_security_guards`, live Keycloak E2E (`User account is 'DISABLED'`) |
| Account linking, recent re-auth (`_require_recent_auth`), concurrent unlink guard | `backend/tests/integration/test_multi_provider_auth.py::test_account_linking_security_and_final_unlink_guard`, `test_auth_security_hardening_regressions` |
| Session fixation, rotation, CSRF & Origin on link/unlink/logout | `backend/tests/integration/test_session_lifecycle.py`, `backend/tests/integration/test_multi_provider_auth.py::test_auth_security_hardening_regressions` |
| Token leakage in DB / API / `localStorage` / `sessionStorage` | `backend/tests/integration/test_multi_provider_auth.py::test_github_oauth_identity_no_token_leak_and_no_auto_merge_by_email`, `frontend/e2e/phase026.spec.ts` |
| Cross-tenant isolation after login | `backend/tests/integration/test_tenant_isolation.py`, `backend/tests/integration/test_multi_provider_auth.py::test_auth_security_hardening_regressions` |
| Safe redirects (`is_safe_redirect_url` & client guard) | `backend/tests/integration/test_multi_provider_auth.py::test_google_keycloak_and_enterprise_oidc_flows_and_security_guards`, `test_auth_security_hardening_regressions` |
| Production SSRF blocks loopback/RFC1918/link-local/metadata & dev `host:port` allowlist | `backend/tests/integration/test_multi_provider_auth.py::test_production_ssrf_blocks_loopback_rfc1918_linklocal_metadata_and_dev_port_allowlist`, `backend/tests/integration/test_oidc_authentication.py::test_oidc_network_ssrf_dns_rebinding_sni_and_limits` |
| Frontend 4-provider availability UI & unauthenticated nav guard | `frontend/e2e/zz-multi-provider-auth.spec.ts` |

## Additional Close-Out Checks

- **PostgreSQL 16 (`postgres:16.6-alpine`):** Alembic `018_multi_provider_auth` verified `upgrade head -> downgrade 017_audit1_persistence_tables -> upgrade head` and concurrent duplicate-identity uniqueness (`['IntegrityError', 'OK']`).
- **Test Isolation (3x Random Order):** `test_load_limits_cancellation.py` (`4 passed`), `test_multi_provider_auth.py` (`6 passed`), and combined 4-file suite (`25 passed` across `pytest-randomly` seeds `111`, `222`, `333`).
- **Secret Scan (`gitleaks`):** Working tree tracked files clean (`0` leaks; untracked `.env` holds local test credentials); full git history (`140 commits`) has only the pre-existing `5966152:.env.render` `WEBHOOK_SECRET` tracked in `HANDOFF.md` `H-001`.
- **Keycloak Realm & Compose Audit:** `securescan-realm.json` uses `publicClient: true` (PKCE `S256`) and clearly labelled dev user `dev-analyst`; `compose.yaml` binds strictly to `127.0.0.1:8080` and pins `quay.io/keycloak/keycloak:26.0.7@sha256:4388e2379b7e870a447adbe7b80bd61f5fbf04e925832b19669fda4957f05a81` (dev profile only).
