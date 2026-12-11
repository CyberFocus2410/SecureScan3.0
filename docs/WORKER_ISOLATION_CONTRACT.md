# SecureScan 3.0 — Worker Isolation Contract (WP-01A Updated)

This contract defines the security boundaries enforced around all customer repository processing and scanner execution.

## 1. Mandatory Isolation Guarantees Enforced in Code

1. **Non-Root Container & Sandbox Execution:**
   - `DockerSandbox` runs every container with `--user=1000:1000` (`backend/app/sandbox/docker.py`).
   - API (`backend.Dockerfile`) and Worker (`worker.Dockerfile`, `static-worker.Dockerfile`) containers also drop root (`USER securescan`, UID/GID `1000`) and run with `cap_drop: ["ALL"]` and `security_opt: ["no-new-privileges:true"]` in Compose.
2. **Linux Capabilities & Privilege Escalation:**
   - `--cap-drop=ALL` and `--security-opt=no-new-privileges:true` enforced on every scanner container command.
3. **Filesystem Restrictions:**
   - `--read-only` root filesystem on scanner containers.
   - Customer worktree mounted strictly read-only (`-v <worktree>:/repo:ro`).
   - Scratch space strictly volatile tmpfs (`--tmpfs /tmp:rw,noexec,nosuid,size=<tmpfs_size>`, `noexec` default).
   - No Docker socket, host filesystem paths, or control-plane secrets mounted inside scanner containers.
   - `BubblewrapSandbox.is_available()` runs a bounded functional namespace/mount test (`bwrap --unshare-net --unshare-pid --ro-bind / / ... -- true`), never trusting `bwrap --version` alone. In unprivileged containers with `cap_drop: ["ALL"]` and `no-new-privileges:true`, functional probing returns `False` so Bubblewrap reports unavailable rather than false readiness.
4. **Resource Bounds, Authoritative Ownership & Peer-Safe Cleanup:**
   - `--memory` (default `512m`), `--cpus` (default `1.0`), `--pids-limit` (default `64`), `--ulimit nofile=1024:1024`, `--rm`.
   - `ExecutionContext` propagates `securescan.managed=true`, `securescan.job_id`, `securescan.worker_id`, `securescan.lease_id`, and `securescan.attempt` across worker threads (`ThreadPoolExecutor` + `copy_context()`) into every managed container.
   - `cleanup_job_containers()` and `cleanup_orphaned_containers(active_leases=..., own_worker_id=...)` scope container termination by job/worker/lease metadata so startup or job cleanup never terminates active peer workers' containers.
   - Execution timeout (`limits.SCANNER_TOOL_TIMEOUT_SECONDS`) kills and removes timed-out containers via `docker rm -f`.
5. **Network Restrictions:**
   - Static scans (`osv-scanner`, `trivy`, `grype`, `pip-audit`, `npm-audit`, `yarn-audit`, `cargo-audit`, `govulncheck`, `guarddog`, `pinact`, `bundler-audit`, SAST, secrets, IaC) remain strictly `--network=none` (`allow_network = False`).
   - Network-enabled adapters (`allow_network = True`) fail closed with `ScannerNetworkPolicyError` -> `NOT_VERIFIED` (`NETWORK_POLICY_BLOCKED`) unless `SCANNER_NETWORK_POLICY_MODE=egress_proxy` with a valid `SCANNER_EGRESS_PROXY_URL` and isolated `SCANNER_EGRESS_DOCKER_NETWORK` (`securescan-egress`). Unrestricted `"bridge"` networking is refused in production and never accepted at the scanner execution boundary.
   - Application HTTP clients (`safe_fetch_response`, `ScopedCrawler`, `DastPipeline`, `DatabaseRuntimeScanner`, `BackendExposureTester`, `LiveSiteDpdpAuditor`, `HttpxProbeAdapter`, `_safe_http_probe`, `EpssKevAttackEnricher`) disable implicit proxy inheritance (`trust_env=False`), use DNS destination pinning, revalidate every redirect hop (blocking loopback/RFC1918/link-local/metadata), and gate optional threat-intel egress on `THREAT_INTEL_EGRESS_ENABLED=false` by default.
6. **Repository Ingestion Without Code Execution:**
   - Git clones use `--depth=1`, `--no-recurse-submodules`, `-c core.hooksPath=/dev/null`, `-c core.symlinks=false`, `-c http.followRedirects=false`, `-c credential.helper=`, `-c protocol.allow=never`, `-c protocol.https.allow=always`, `-c filter.lfs.required=false`.
   - Zip uploads block `..`, drive letters, null bytes, symlinks (`0o120000`), FIFOs/devices, compression ratio > 100x (`> 1MB`), file count > `MAX_FILE_COUNT`, single file > `MAX_SINGLE_FILE_BYTES`, and total repo > `MAX_REPO_SIZE_BYTES`.
   - Repository lifecycle hooks (`package.json` postinstall, `setup.py`, Dockerfiles) are never automatically executed (deferred to WP-04 isolated build work).

## 2. Guarantees Requiring Stronger Host / Cloud Runtime Infrastructure

The following protections depend on the host Linux VM / orchestrator configuration outside application Python code:
- **Container Runtime Kernel Isolation (Recommended for multi-tenant SaaS):** Standard Docker uses the shared Linux host kernel (`runc`). Multi-tenant SaaS production deployments should run worker containers under **gVisor (`runsc`)** (`DockerSandbox(runtime="runsc")`) or dedicated **Firecracker microVMs**.
- **Nested User Namespaces for In-Container `bubblewrap`:** Default Docker seccomp/AppArmor profiles inside a rootless worker container may block nested `bwrap` namespace creation unless running on a bare-metal Linux worker node/systemd service or via dedicated VM worker isolation with Docker Engine access restricted to the worker host (never mounted on the public API host).
- **Outbound Egress Firewall for Network-Enabled Workers:** Static workers require zero internet access once images are built (`internal` network in VPC/security group); DAST workers should sit behind a dedicated egress HTTP/HTTPS filtering proxy rather than unrestricted VPC internet egress.
