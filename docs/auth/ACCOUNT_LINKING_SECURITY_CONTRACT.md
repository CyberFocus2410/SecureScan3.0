# Account Linking Security Contract

## Core Rules

1. **No Auto-Merge by Email:** Signing in via Provider B with an email address matching an existing Provider A user does **not** automatically link or merge accounts. A separate user is provisioned (when auto-provisioning is enabled) or login is denied.
2. **Explicit Authenticated Linking Only:**
   - Initiated via `POST /api/v1/auth/identities/{provider}/link` while holding a valid `AuthenticatedSessionModel` and CSRF token.
   - Creates an `OidcAuthTransactionModel` with `intent="LINK"` and `linking_user_id=<current_user_id>`.
   - Callback requires the same authenticated user session to match `tx.linking_user_id`; mismatched or unauthenticated callbacks are rejected (`401`/`403`) and audited.
3. **Conflict Rejection:** If `(issuer, subject)` is already bound to a different user, linking fails with `409 Conflict` without modifying either user.
4. **Disabled User Denial:** `DISABLED` users cannot complete `LOGIN` or `LINK` callbacks.
5. **Final Identity Protection:** `POST /api/v1/auth/identities/{identity_id}/unlink` refuses (`400 Bad Request`) to unlink the user's sole remaining `ExternalIdentityModel` row so users cannot lock themselves out.
6. **Audit Trail:** All link and unlink operations emit `AuthorizationAuditEventModel` records (`LINK_IDENTITY`, `UNLINK_IDENTITY`, `LINK_IDENTITY_CONFLICT`).
