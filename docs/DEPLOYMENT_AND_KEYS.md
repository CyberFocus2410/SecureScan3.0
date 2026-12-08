# SecureScan 3.0 — Deployment & API Keys Guide

This guide covers:
1. How to obtain every optional API key and OAuth credential.
2. How to host the **Frontend on Vercel** and the **Backend + Docker Scanners** on a container/VM host.

---

## Architecture Note for Vercel
- **Vercel (`frontend/`)** builds and serves the React + Vite SPA (`frontend/vercel.json`).
- **Backend (`backend/`)** requires **Docker** (for sandboxed `gitleaks`, `trufflehog`, `semgrep`, `bandit`), **PostgreSQL 16**, and **Redis** — Vercel serverless functions cannot run Docker containers or long-running audit workers. Host the backend on a Docker-capable platform (e.g., **Fly.io**, **Railway**, **Render**, **DigitalOcean**, or an **AWS/GCP VM**) using `infrastructure/compose.yaml` behind HTTPS.

---

## Part 1: How to Get Required Keys & Credentials

### 1. Google OAuth (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`)
1. Go to [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials).
2. Create or select a project, then configure **OAuth consent screen** (External or Internal, scopes: `openid`, `email`, `profile`).
3. Click **Create Credentials → OAuth client ID → Web application**.
4. Add **Authorized redirect URI**:
   - Local: `http://127.0.0.1:8800/api/v1/auth/google/callback` (or `http://localhost:3000/api/v1/auth/google/callback` if proxied)
   - Production: `https://api.yourdomain.com/api/v1/auth/google/callback`
5. Set in backend environment:
   ```env
   GOOGLE_AUTH_ENABLED=true
   GOOGLE_CLIENT_ID=<your-client-id>
   GOOGLE_CLIENT_SECRET=<your-client-secret>
   ```

### 2. GitHub OAuth (`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`)
1. Go to [GitHub → Settings → Developer settings → OAuth Apps](https://github.com/settings/developers).
2. Click **New OAuth App**.
3. Set **Homepage URL** to `https://app.yourdomain.com` (your Vercel URL) and **Authorization callback URL** to:
   - `https://api.yourdomain.com/api/v1/auth/github/callback`
4. Generate a Client Secret and set in backend environment:
   ```env
   GITHUB_AUTH_ENABLED=true
   GITHUB_CLIENT_ID=<your-client-id>
   GITHUB_CLIENT_SECRET=<your-client-secret>
   ```

### 3. GitHub Token for Live Remediation PRs (`GITHUB_TOKEN`) *(Optional)*
1. Go to [GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens](https://github.com/settings/tokens?type=beta).
2. Select target repositories and grant **Contents: Read and write** and **Pull requests: Read and write**.
3. Set in backend environment:
   ```env
   LIVE_GITHUB_WRITES_ENABLED=true
   GITHUB_TOKEN=github_pat_...
   ```

### 4. AI Swarm LLM Key (`SWARM_LLM_*` or `GEMINI_API_KEY`) *(Optional)*
- **Option A — Free Local Ollama (no external key):**
  ```env
  SWARM_LLM_PROVIDER=ollama
  SWARM_LLM_BASE_URL=http://127.0.0.1:11434/v1
  SWARM_LLM_MODEL=llama3.1
  ```
- **Option B — OpenAI / OpenAI-Compatible API:**
  1. Create an API key at [platform.openai.com/api-keys](https://platform.openai.com/api-keys).
  2. Set:
     ```env
     SWARM_LLM_PROVIDER=openai_compatible
     SWARM_LLM_BASE_URL=https://api.openai.com/v1
     SWARM_LLM_MODEL=gpt-4o-mini
     SWARM_LLM_API_KEY=sk-...
     ```
- **Option C — Gemini API (for AI explanations):**
  1. Create a key at [aistudio.google.com/apikey](https://aistudio.google.com/apikey).
  2. Set `GEMINI_API_KEY=...` and `AI_EXPLAIN_ENABLED=true`.

### 5. Secret Keys to Generate Yourself (`WEBHOOK_SECRET`, `POSTGRES_PASSWORD`)
Run in PowerShell or bash:
```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

---

## Part 2: Hosting Frontend on Vercel

1. Push your branch (e.g., `wo/c9b642e7-fixpack` or merge to `main`) to GitHub.
2. Open [vercel.com/new](https://vercel.com/new) and import `CyberFocus2410/SecureScan3.0`.
3. Configure **Project Settings**:
   - **Root Directory:** `frontend`
   - **Framework Preset:** `Vite` (auto-detected via `frontend/vercel.json`)
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
4. Add **Environment Variable** in Vercel:
   - `VITE_API_BASE_URL` = `https://api.yourdomain.com` *(must be `https://` in production; `secureClient.ts` rejects plain `http://` for non-localhost origins)*
5. Click **Deploy**.

---

## Part 3: Hosting Backend + Scanners (Docker Host)

1. Provision a Linux VM or container host with Docker, PostgreSQL 16, and Redis, and point `api.yourdomain.com` to it with HTTPS (Caddy, Nginx, or cloud load balancer).
2. Build the static scanner sandbox image (`securescan-012b-static:local`) or run `infrastructure/compose.yaml`.
3. Run Alembic migrations:
   ```bash
   cd backend
   alembic upgrade head
   ```
4. Set production environment variables on the backend:
   ```env
   ENVIRONMENT=production
   DATABASE_URL=postgresql://securescan:<STRONG_PASSWORD>@postgres:5432/securescan
   REDIS_URL=redis://redis:6379/0
   PUBLIC_APP_URL=https://app.yourdomain.com
   AUTH_CALLBACK_BASE_URL=https://api.yourdomain.com
   CORS_ORIGINS=["https://app.yourdomain.com"]
   TRUSTED_FRONTEND_ORIGINS=["https://app.yourdomain.com"]
   EXECUTION_ENABLED=true
   DAST_ENABLED=true
   RUNTIME_DB_ENABLED=true
   SANDBOX_IMAGE=securescan-012b-static:local
   WEBHOOK_SECRET=<32-char-random-secret>
   ```
5. Note on **DAST (`E07`) & Runtime DB (`E16`)**: Target URLs scanned via DAST/Runtime DB must be **publicly routable HTTPS domains** with verified DNS TXT or `.well-known` HTTP ownership tokens (private/loopback IPs are blocked by anti-SSRF rules).
