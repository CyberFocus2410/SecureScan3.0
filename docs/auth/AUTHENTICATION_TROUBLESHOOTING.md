# Authentication Troubleshooting

| Symptom | Cause | Resolution |
| :--- | :--- | :--- |
| Provider button is disabled on `/login` with "Not configured" | `*_AUTH_ENABLED=false` or missing `*_CLIENT_ID` / `*_ISSUER` | Set required env vars in `.env` and restart backend. |
| `401 Invalid or expired authentication transaction` | Transaction expired (> `OIDC_AUTH_TRANSACTION_TTL_SECONDS`), replayed, or missing `securescan_oidc_tx` binding cookie | Retry login from `/login` in the same browser context; ensure `AUTH_CALLBACK_BASE_URL` matches cookie host. |
| `401 Provider mix-up detected` | Callback hit `/api/v1/auth/<B>/callback` for a transaction started on `<A>` | Ensure IdP redirect URI points to `/api/v1/auth/<provider>/callback`. |
| `400 Redirect target is not permitted` | `return_to` is an external URL or untrusted origin | Use a relative path (e.g. `/workspace`) or an origin listed in `TRUSTED_FRONTEND_ORIGINS`. |
| `409 Cannot unlink your only remaining sign-in identity` | Attempted to unlink the last `ExternalIdentityModel` | Link another provider before unlinking the current one. |
| Keycloak HTTP issuer rejected | `OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=false` or `ENVIRONMENT=production` | Only use `http://localhost`/`http://127.0.0.1` in `development`/`test` with `OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=true`. |
