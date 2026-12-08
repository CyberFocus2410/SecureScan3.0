# Local Development Setup (Multi-Provider Auth)

1. Copy `.env.example` to `.env` (never commit `.env`).
2. Run database migrations:
   ```bash
   cd backend && alembic upgrade head
   ```
   Current head: `018_multi_provider_auth`.
3. Enable at least one provider in `.env` (for example, `KEYCLOAK_AUTH_ENABLED=true` with `OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=true` in `ENVIRONMENT=development`, or `ENTERPRISE_OIDC_ENABLED=true` / `OIDC_ENABLED=true`).
4. Set `PUBLIC_APP_URL=http://localhost:5173`, `AUTH_CALLBACK_BASE_URL=http://localhost:8000`, and `TRUSTED_FRONTEND_ORIGINS=http://localhost:5173,http://127.0.0.1:5173`.
5. Start backend and frontend:
   ```bash
   uvicorn app.main:app --reload --port 8000
   cd frontend && npm run dev
   ```
