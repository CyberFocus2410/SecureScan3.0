# Session Revocation & Renewal Contract (Phase 02.3)

**Authoritative Store:** `authenticated_sessions` table in PostgreSQL/SQLite (no process-local revocation cache).

---

## 1. Authoritative Validity Decision (`validate_authenticated_session`)

A session is valid **if and only if**:
1. Credential is present and syntactically valid (`32 <= len <= 256`).
2. `credential_hash` matches a row in `authenticated_sessions`.
3. `status == 'ACTIVE'`.
4. `now < idle_expires_at` and `now < absolute_expires_at` (otherwise atomically transitioned to `EXPIRED` with `EXPIRED` audit event).
5. Owning `UserModel.status == 'ACTIVE'` (`DISABLED`, `SUSPENDED`, `PENDING` fail closed with `403`).
6. Database lookup succeeds (any `SQLAlchemyError` fails closed with `401`).

---

## 2. Atomic Rotation & Concurrency Semantics

- `renew_and_rotate_session` executes a conditional `UPDATE`:
  `WHERE id = :sid AND credential_hash = :old_hash AND status = 'ACTIVE' AND idle_expires_at > :now AND absolute_expires_at > :now`
- **Concurrent Renewals:** Exactly one thread/worker receives `rowcount == 1`; the competing thread receives `rowcount == 0` and fails closed (`401`). The superseded credential is immediately invalidated.
- **Concurrent Logout + Renewal:** If logout/revocation commits first (`status = 'REVOKED'`), renewal receives `rowcount == 0` and cannot resurrect the revoked session. If renewal commits first, the rotated credential is still bound to the same `session_id` and is immediately invalidated by subsequent `revoke_session(session_id=...)` or `revoke_all_user_sessions(user_id=...)`.

---

## 3. Revocation Scope

- **Logout (`POST /api/v1/auth/logout`):** Revokes current session server-side (`LOGOUT` event) and clears cookie.
- **Specific Session Revocation (`POST /api/v1/auth/sessions/{id}/revoke`):** Enforces `session.user_id == actor_user_id` (`404` otherwise).
- **User-Wide Revocation (`POST /api/v1/auth/sessions/revoke-all`):** Revokes all `ACTIVE` sessions for the authenticated user.
- **Organization-Scoped Revocation Boundary (`POST /api/v1/organizations/{org_id}/users/{user_id}/sessions/revoke`, Phase 02.4A):** Global sessions (`authenticated_sessions`) are user-wide across organizations. Self-revocation (`actor_principal.user_id == target_user_id` with active `MEMBERSHIP_MANAGE` in `org_id`) remains functional; cross-user global session revocation (`actor_principal.user_id != target_user_id`) fails closed with `403` (`CROSS_USER_GLOBAL_SESSION_REVOCATION_FORBIDDEN`) so an organization administrator cannot terminate a multi-organization user's sessions in unrelated organizations. Organization-scoped access removal uses `POST /api/v1/organizations/{org_id}/members/{user_id}/revoke`.
