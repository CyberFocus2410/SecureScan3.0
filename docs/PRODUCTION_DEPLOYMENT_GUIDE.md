# SecureScan 3.0 — Production Deployment Guide (WP-01A Updated)

## 1. Local Development vs. Production Topology

| Setting / Aspect | Local Development (`.env`) | Production (`compose.yaml`, Linux VM) |
|---|---|---|
| `ENVIRONMENT` | `development` | `production` |
| `DEBUG` | `false` | `false` (enforced by `validate_production_settings`) |
| `SECURESCAN_PROCESS_ROLE` | `all` (or separated `api` + `worker`) | `api` on API service; `worker` on worker service |
| `SANDBOX_ALLOW_HOSTED_SUBPROCESS` | `false` | `false` (mandatory; fail-closed if `true`) |
| `SANDBOX_BACKEND` | `auto` (Docker Desktop / Linux Docker) | `auto` / `docker` (on isolated worker VM) or `bubblewrap` (Linux worker host) |
| `DATABASE_URL` | `sqlite:///./securescan_dev.db` | `postgresql://securescan:<pw>@postgres:5432/securescan` |
| `REDIS_URL` | `redis://localhost:6379/0` | Authenticated Redis (`redis://:<REDIS_PASSWORD>@redis:6379/0` with `--requirepass` & AOF enabled) |
| `SCANNER_NETWORK_POLICY_MODE` | `deny` | `deny` (static `--network=none`) or `egress_proxy` with `SCANNER_EGRESS_PROXY_URL` & `SCANNER_EGRESS_DOCKER_NETWORK` |
| TLS Termination | Local HTTP (`127.0.0.1`) | Reverse proxy (Nginx/Caddy/ALB) terminating TLS 1.2+ and forwarding `X-Forwarded-Proto: https` |

> [!IMPORTANT]
> **Cloud PaaS Limitation (Vercel / Render):** PaaS web dynos without Docker/Bubblewrap isolation **cannot** execute untrusted repository scanners. Set `SECURESCAN_PROCESS_ROLE=api`, `SANDBOX_ALLOW_HOSTED_SUBPROCESS=false`, and `EXECUTION_ENABLED=false` on PaaS API deployments unless you attach a dedicated Docker/Bubblewrap Linux worker node over private/TLS Redis + shared persistent storage (`CONFIGURATION_REQUIRED` for unprovisioned external cloud VMs).

## 2. Deterministic Production Startup Procedure (Linux Docker Host)

1. **Create production `.env` (never commit secrets):**
   ```bash
   cp .env.example .env
   # Set ENVIRONMENT=production, strong POSTGRES_PASSWORD, ADMIN_TOOLS_TOKEN, WEBHOOK_SECRET,
   # TRUSTED_FRONTEND_ORIGINS, PUBLIC_APP_URL, AUTH_CALLBACK_BASE_URL, and REDIS_URL.
   ```
2. **Build scanner & sidecar images:**
   ```bash
   chmod +x scripts/build_sidecars.sh
   ./scripts/build_sidecars.sh
   ```
3. **Start database & Redis dependencies:**
   ```bash
   docker compose up -d postgres redis
   docker compose ps
   ```
4. **Run database migrations deterministically (`001`–`018`):**
   ```bash
   docker compose run --rm api python -m alembic -c alembic.ini upgrade head
   ```
5. **Start control-plane API, worker supervisor, and web edge:**
   ```bash
   docker compose up -d --build api worker web
   ```
6. **Verify service readiness:**
   ```bash
   curl -fsS http://127.0.0.1:8000/api/v1/live
   curl -fsS http://127.0.0.1:8000/api/v1/health
   # Authenticated operator check (requires ADMIN_TOOLS_TOKEN):
   curl -fsS -H "Authorization: Bearer $ADMIN_TOOLS_TOKEN" http://127.0.0.1:8000/api/v1/admin/operations
   ```

## 3. Reverse Proxy / TLS Guidance

- Bind `securescan-api` (`127.0.0.1:8000`) and `securescan-postgres`/`securescan-redis` strictly to loopback/private networks; expose only TLS ports `80`/`443` publicly via Nginx or Caddy.
- Configure HTTPS with HSTS, `client_max_body_size` matching `MAX_REPO_SIZE_BYTES`, request timeouts >= 120s for upload/report downloads, and forward `Host`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto`.

## 4. Resource Sizing Guidance

| Profile | vCPU | RAM | Disk | Notes |
|---|---|---|---|---|
| Minimal Single-Node Verification | 4 vCPU | 8 GB | 40 GB SSD | Core static scanners + 1–2 concurrent jobs |
| Standard Production Worker | 8 vCPU | 16 GB | 100 GB NVMe | All 10+ sidecar images (`securescan-sast-heavy`, `zap`, `browser`, `ai`) + Postgres/Redis |
| Dedicated Separated Cluster | API: 2 vCPU / 2 GB; Worker: 8+ vCPU / 16+ GB | Independent scaling | Shared RWX / block volumes (`worktrees`, `evidence`, `reports`) | Isolates internet-facing control plane from scan execution host |

## 5. Shutdown, Upgrade & Rollback

- **Graceful stop:** `docker compose stop worker api web` (supervisor traps `SIGTERM`, drains/stops heartbeat, and runs orphan container cleanup) followed by `docker compose down` (preserves named volumes `postgres_data`, `redis_data`, `worktrees_data`, `evidence_data`, `reports_data`).
- **Rollback:** Take a pre-upgrade snapshot via `python scripts/backup_restore.py backup --dir /backups/pre-upgrade`, downgrade Alembic only for the target release revision if schema rollback is required (`alembic -c alembic.ini downgrade <rev>`), redeploy prior image tag, and verify `/api/v1/health` + `/api/v1/admin/operations`.
