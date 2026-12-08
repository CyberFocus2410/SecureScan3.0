# Phase 01.2B baseline remediation completion

**Disposition** BLOCKED pending independent review and the remaining operational checks below. Phase 02 remains NOT_STARTED.

Baseline revision `a5b56e632c76540a379eca288a2211658e7553f3`. Proposed source changes remain in `tmp/phase01-blocker-fixes` on `codex/phase01-blocker-fixes`. The main application checkout and global Python were preserved. Only disposable local containers and synthetic inputs were used for integration checks.

## Implementation and evidence

| Area | Result |
|---|---|
| Windows Python environment | Recreated CPython 3.11.9 x64 environment, installed pinned wheels, recorded transitive versions in the Windows lock, and passed pip check. The application has no google-genai dependency or imports. Isolating the application therefore resolves its Pydantic conflict without upgrading Pydantic or touching the host package. Semgrep 1.102.0 has no compatible Windows wheel and remains pinned for the Linux worker. |
| Rendering | ReportLab 4.2.5 generated a synthetic PDF. WeasyPrint 63.1 installed, but Windows could not load native libgobject-2.0-0 (error 0x7e). Native Windows rendering remains unavailable. |
| Migrations | PostgreSQL exposed nonportable Boolean defaults and insufficient Alembic revision storage. Corrected both without changing historical revision IDs. Added migration 006 for per-session repository URL registration and historical artifact labeling, and 007 for the missing audit-target foreign key. Scratch PostgreSQL 16.15 reached head, rolled back, and re-upgraded. Table names, column names and PKs matched 26 ORM models. The audit-target foreign key now matches the ORM. SQLite round-trip and backfill tests passed. Revision 007 rejects pre-existing orphan links for review instead of deleting them. Revision 006 refuses downgrade after distinct sessions create duplicate canonical URLs because global uniqueness cannot be restored without a data decision. |
| API and queue | Disposable Redis 7.4.1 responded. RQ 2.1.0 executed benign success, failure and queued-cancellation jobs. Loopback Uvicorn startup returned readiness 200 against real PostgreSQL and Redis with a registered synthetic worker. The API now confirms cancellation only for queued audits. A compare-and-set worker claim prevents a cancelled or duplicate delivery from starting, and running cancellation returns 409. |
| Repository and artifacts | Separate sessions can register the same public URL without inheriting the other session?s branch, revision, derived metadata or audit access. Existing grants from 005 remain intact. Cross-session findings, remediation and report download requests were denied, and expired reports were rejected. New upload metadata no longer includes a session ID prefix. Legacy UUID capabilities lack expiration, central revocation and organization identity. OIDC and project/tenant RBAC remain Phase 02 work. |
| Historical evidence | Existing reports and audits without revision markers surface REASSESSMENT_REQUIRED. Legacy bytes remain unchanged and downloads carry a historical filename and evidence-status header. Regenerated JSON, PDF and Markdown reports label legacy evidence. Security, DPDP and report UI display the status. CURRENT_PIPELINE identifies the new evaluation path only. It carries no independent acceptance or guarantee. |
| Outbound policy | Shared HTTP fetch resolves and validates addresses, connects to the validated IP, preserves Host and TLS certificate name, rejects redirects and proxies, and limits response size. DNS proof uses a fixed resolver. Webhooks require an allowlisted HTTPS host and signing secret. Git public imports revalidate the URL and branch, use HTTPS-only transports, disable redirects and credential helpers, and reject a mismatched requested revision. Live egress and host DNS controls for Git and package/tool providers are deployment requirements beyond the guarded HTTP helper. |
| Runtime assessment | Both passive and active DAST entry points fail closed without the isolation and ownership boundary. The legacy worker records runtime work as skipped and returns a partial result when requested. Phase 03 must provide scoped leases, isolated worker startup, enforced egress, bounded resource limits and cancellation. No runtime scan was run. |
| GitHub PR | Missing or unusable provider data returns unavailable with no PR receipt. Phase 13 must supply an immutable base revision, a reproducible verified patch, an auditable developer approval tied to the patch hash and repo, a scoped provider identity and authenticated actual receipt, and explicit provider failure outcomes. No external PR was created. |

## Local commands and outcomes

Run from `tmp/phase01-blocker-fixes`. Commands needing Docker daemon, public package metadata, or relaxed Windows filesystem traversal were individually authorized. This validates local behavior and does not constitute deployment approval.

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip --isolated --disable-pip-version-check install --index-url https://pypi.org/simple --only-binary=:all: --retries 0 --timeout 12 -r backend/requirements.txt
.venv/Scripts/python.exe -m pip check
.venv/Scripts/python.exe -m pip freeze
```

The initial full Windows wheel install failed on the Semgrep wheel. The platform-qualified install and pip check succeeded. The resulting 144-package Windows snapshot is in `backend/requirements.windows.lock`. Core versions are FastAPI 0.115.6, Pydantic 2.10.4, SQLAlchemy 2.0.36, Alembic 1.14.0, Redis client 5.2.1, RQ 2.1.0, httpx 0.28.1 and httpcore 1.0.9. AST validation and `git diff --check` passed.

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
.venv/Scripts/python.exe .venv/phase012b_inventory.py .venv/phase012b_results.json -q --tb=short -p no:cacheprovider backend/tests
```

Exit 0. **182 collected, 147 passed, 0 failed and 35 blocked**, shown as skips by pytest. The first broad host run exposed a stale normalization variable, a test expecting cancellation to succeed on already-running work, and a scope unit test using a live DNS name. Corrected those before the final run. Phase 01 reported 66 passing tests across two selected runs. The new inventory covers more cases and preserves per-case reasons for exclusions. It does not claim full execution. The exact selection harness is included in the [test inventory](../audit/PHASE_01_2B_TEST_INVENTORY.md).

```powershell
docker version --format '{{.Client.Version}}|{{.Server.Version}}'
docker compose config --services
docker compose -f infrastructure/compose.yaml config --services
npm.cmd --prefix frontend --ignore-scripts run type-check
npm.cmd --prefix frontend --ignore-scripts run build -- --outDir $phaseOutput
```

Docker client/server both 29.6.1 after authorized access. Both Compose files named the expected five services. The default Vite loader passed outside the filesystem restriction that previously prevented esbuild traversal, with 1,640 modules transformed. Browser end-to-end journeys were not run. API fixtures covered repository registration, target verification, artefact expiry and operator access.

### PostgreSQL, Redis and API integration

The local PostgreSQL server used cached official `postgres:16-alpine` (16.15). It is in the same supported major family as the Compose 16.6 tag, which was not exercised. Redis used the Compose tag `redis:7.4.1-alpine`. Both ports were bound to loopback.

```powershell
docker run --pull never --rm -d --name <temporary-pg-name> -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=<fixture-password> -e POSTGRES_DB=securescan_phase012b postgres:16-alpine
docker run --pull never --rm -d --name <temporary-redis-name> -p 127.0.0.1::6379 redis:7.4.1-alpine
docker exec <temporary-pg-name> pg_isready -U postgres -d securescan_phase012b
docker exec <temporary-redis-name> redis-cli ping
```

Ports 64929 and 57106 were used for this run. The smoke harness set DATABASE_URL and REDIS_URL to those disposable services, ran `alembic.command.downgrade(cfg, "base")` and `alembic.command.upgrade(cfg, "head")`, compared the schema, executed RQ SimpleWorker jobs using one benign addition, one deliberate arithmetic failure and one cancelled addition, and started Uvicorn on a pre-bound loopback socket. Result exit 0, head `007_audit_target_fk`, 26 app tables, readiness 200. The synthetic worker registration was used for the readiness probe, separate from the static image assessment.

### Standalone scanner provenance

The original Gitleaks and TruffleHog hashes both differed from the exact upstream Linux x86-64 archive checksums. The repository now uses the upstream values. Downloaded archives matched those values byte-for-byte. In a read-only, no-network Linux container, Gitleaks 8.21.2 and TruffleHog 3.88.3 completed a clean static fixture. TruffleHog used no credential verification. These checks validate the pinned standalone binaries and fixture invocation. They do not establish end-to-end scanner coverage through SecureScan.

Syft, Hadolint, actionlint and gosec published text checksums also differed from the local pins. Their metadata was corrected without executing or adding adapters. OSV-Scanner's release lists the pinned asset name without a digest in the reviewed metadata. Trivy and zizmor did not return an exact pinned asset match from the reviewed release listings. These three remain unverified and are outside default managed installation. Package-manager digest declarations, signature/attestation coverage and licensing remain independent checks.

- [Gitleaks checkpoint](https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_checksums.txt)
- [TruffleHog checkpoint](https://github.com/trufflesecurity/trufflehog/releases/download/v3.88.3/trufflehog_3.88.3_checksums.txt)
- [Syft checkpoint](https://github.com/anchore/syft/releases/download/v1.19.0/syft_1.19.0_checksums.txt)
- [Hadolint checkpoint](https://github.com/hadolint/hadolint/releases/download/v2.12.0/hadolint-Linux-x86_64.sha256)
- [actionlint checkpoint](https://github.com/rhysd/actionlint/releases/download/v1.7.4/actionlint_1.7.4_checksums.txt)
- [gosec checkpoint](https://github.com/securego/gosec/releases/download/v2.21.4/gosec_2.21.4_checksums.txt)

### Static worker startup and execution isolation

Built `securescan-012b-static:local` with the reviewed static-worker Dockerfile and narrow build context. Build exit 0. Final local manifest-list digest `sha256:71beb44a58c3b2f87241fcdd80713fc3fa56524ce9a2208c1c05ee67c4791c1d`. Both verified scanner archives installed during the build.

```powershell
docker build --pull=false -t securescan-012b-static:local -f "$ctx/infrastructure/docker/static-worker.Dockerfile" $ctx
docker network create --internal $network
docker network connect $network $redis
docker run -d --rm --pull never --name $worker --network $network --cap-drop ALL --security-opt no-new-privileges --memory 512m --pids-limit 128 --read-only --tmpfs /tmp:rw,size=128m -e "REDIS_URL=redis://${redis}:6379/0" -e RQ_QUEUE_NAME=securescan_012b_static securescan-012b-static:local
docker exec $worker bwrap --unshare-all --ro-bind / / /usr/bin/true
```

The actual Linux worker started as RQ 2.1.0 and consumed `operator.add(12, 8)` from the internal Redis queue. Verified result 20, job exit 0. The Bubblewrap probe exited **1** with `No permissions to create new namespace`. The worker and package installation are operational in these checks. The assessment sandbox is blocked on this Docker configuration, and no scan was dispatched through it. Validate a runner with supported unprivileged namespaces, restrictive egress and resource controls, then repeat the sandbox and static fixture tests. No container privileges were relaxed and no host Docker socket was mounted in the worker. Both repository Compose configurations passed `docker compose config --quiet` independently.

## Independent review handoff

Review the isolated branch, archived test statuses, migration orphan handling, audit and artifact access boundaries, isolated worker logs and unresolved scanner provenance. Confirm the platform native renderer and supported deployment configuration, introduce phase-appropriate identity and job boundaries, and obtain independent approval before changing the overall gate. Earlier artifacts retain original evidence. Phase 02 was not started.

All three disposable containers were stopped and their internal network was removed successfully. The local build image and review artifacts remain available.
