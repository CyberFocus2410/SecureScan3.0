# SecureScan 3.0 — Worker Isolation Contract (WP-01)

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
   - `BubblewrapSandbox` adds `--ro-bind`, `--tmpfs /tmp`, `--unshare-net`, `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--die-with-parent`, `--new-session`.
4. **Resource Bounds & Cleanup:**
   - `--memory` (default `512m`), `--cpus` (default `1.0`), `--pids-limit` (default `64`), `--ulimit nofile=1024:1024`, `--rm`.
   - Labels `securescan.managed=true` and `securescan.job_id=<audit_id>` attached to every container for startup orphan cleanup (`WorkerSupervisor.reconcile_startup`) and `finally:` job cleanup (`_cleanup_job_containers`).
   - Execution timeout (`limits.SCANNER_TOOL_TIMEOUT_SECONDS`) kills and removes timed-out containers via `docker rm -f`.
5. **Network Restrictions:**
   - Static scans default strictly to `--network=none`.
   - Only `"none"` and `"bridge"` network modes are permitted by `build_container_cmd()` (`host`/`container` modes raise `ValueError`).
   - DAST/live-website execution remains disabled unless `DAST_ENABLED=true`, target ownership is verified in DB (`assert_target_can_be_scanned`), and SSRF guards (`safe_fetch.py`) block loopback/RFC1918/link-local/metadata IP ranges in production.
6. **Repository Ingestion Without Code Execution:**
   - Git clones use `--depth=1`, `--no-recurse-submodules`, `-c core.hooksPath=/dev/null`, `-c core.symlinks=false`, `-c http.followRedirects=false`, `-c credential.helper=`, `-c protocol.allow=never`, `-c protocol.https.allow=always`, `-c filter.lfs.required=false`.
   - Zip uploads block `..`, drive letters, null bytes, symlinks (`0o120000`), FIFOs/devices, compression ratio > 100x (`> 1MB`), file count > `MAX_FILE_COUNT`, single file > `MAX_SINGLE_FILE_BYTES`, and total repo > `MAX_REPO_SIZE_BYTES`.
   - Repository lifecycle hooks (`package.json` postinstall, `setup.py`, Dockerfiles) are never automatically executed (deferred to WP-04 isolated build work).

## 2. Guarantees Requiring Stronger Host / Cloud Runtime Infrastructure

The following protections depend on the host Linux VM / orchestrator configuration outside application Python code:
- **Container Runtime Kernel Isolation (Recommended for multi-tenant SaaS):** Standard Docker uses the shared Linux host kernel (`runc`). Multi-tenant SaaS production deployments should run worker containers under **gVisor (`runsc`)** (`DockerSandbox(runtime="runsc")`) or dedicated **Firecracker microVMs**.
- **Nested User Namespaces for In-Container `bubblewrap`:** Default Docker seccomp/AppArmor profiles inside a rootless worker container may block nested `bwrap` namespace creation unless running on a bare-metal Linux worker node/systemd service or via dedicated VM worker isolation with Docker Engine access restricted to the worker host (never mounted on the public API host).
- **Outbound Egress Firewall for Network-Enabled Workers:** Static workers require zero internet access once images are built (`internal` network in VPC/security group); DAST workers should sit behind a dedicated egress HTTP/HTTPS filtering proxy rather than unrestricted VPC internet egress.
