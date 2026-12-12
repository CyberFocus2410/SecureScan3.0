# SecureScan 3.0 — WP-01B Final Egress Policy Security Remediation

**Branch:** `wo/wp01-execution-infra`
**Prior Closure Record:** `5f3e1143e11112655f1995aa591eec09e256177b` (`WP-01AR`: `WP01_BLOCKED` on single Task 02 egress defect)
**Preserved History:** `e8103e85a438de5f3de5ed871a3a5539182acceb` (`WP-01A`), `5e9f1d8593f4fca42bcd7030af75721e536375ea` (`WP-01R`), `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff` (`WP-01`)

---

## 1. Root Cause Fixed (`WP-01AR` Defect #1)

Previously, `resolve_scanner_network_policy()` trusted `SCANNER_NETWORK_POLICY_MODE="egress_proxy"` solely on `SCANNER_EGRESS_PROXY_URL` starting with `http(s)://`, without inspecting whether `SCANNER_EGRESS_DOCKER_NETWORK` existed as a Docker `--internal` network (`Internal=true`) or whether the proxy was actually reachable inside that internal network. Additionally, `DockerSandbox.build_container_cmd()` accepted `settings.SCANNER_EGRESS_DOCKER_NETWORK` verbatim in `allowed_networks`, permitting `--network=bridge` in production when misconfigured.

## 2. Concrete Corrections Implemented

1. **Docker Internal-Network Inspection (`backend/app/sandbox/docker.py`):**
   - Added `DockerSandbox.inspect_network_internal(network_name)` executing `docker network inspect <net>` and failing closed unless `Internal is True`, `Driver` is not `host`/`null`/`ipvlan`/`macvlan`, and the network name is valid and not in `{"bridge", "host", "none", "default", "docker0"}`.
   - Hardened `DockerSandbox.build_container_cmd()` to reject unauthorized network/privilege override keys (`extra_networks`, `networks`, `additional_networks`, `add_host`, `extra_hosts`, `network_mode`, `links`, `pid_mode`, `ipc_mode`, `uts_mode`, `privileged`, `cap_add`), reject comma/colon/whitespace network specs, reject `"bridge"` in production or when `enforce_egress_policy=True`, and run `inspect_network_internal()` before attaching any non-`none` custom network.

2. **Verified Egress-Proxy Infrastructure Admission (`backend/app/scanners/runner.py`):**
   - Added `_validate_proxy_url()` (rejects missing/non-http(s)/loopback hosts, embedded credentials, query/fragment injection), `probe_proxy_connectivity()` (runs a bounded non-root probe inside `--network=<docker_net>` verifying TCP reachability to the proxy endpoint), and `verify_scanner_egress_infrastructure()`.
   - Updated `resolve_scanner_network_policy()` so `allow_network=True` fails closed (`ScannerNetworkPolicyError` -> `NOT_VERIFIED` / `NETWORK_POLICY_BLOCKED`) unless BOTH an `--internal` Docker network (`Internal=true`) AND a reachable egress proxy are verified, and sets `NO_PROXY=""` inside the isolated container.
   - Updated `execute_sandboxed_command()` to reject unauthorized network escalation overrides in `docker_opts` / `limits_override` (e.g., offline `allow_network=False` with `network != "none"`, `network="host"`, or extra network attachments) and always enforce `enforce_egress_policy=True`.

3. **Adapter & Capability Honesty (`backend/app/core/config.py`, `assessment_execution.py`, `httpx_probe.py`):**
   - `validate_production_settings()` rejects loopback `SCANNER_EGRESS_PROXY_URL` and reserved/non-internal `SCANNER_EGRESS_DOCKER_NETWORK` (`bridge`, `host`, `none`, `default`, `docker0`).
   - `execution_capabilities()["dynamic"]` now reports `"AVAILABLE"` ONLY when `DAST_ENABLED=true` AND verified egress infrastructure passes (`verify_scanner_egress_infrastructure()` locally/on worker, or worker heartbeat `capabilities["dynamic"] == "AVAILABLE"` in separated `api` mode).
   - `HttpxProbeAdapter` catches `ScannerNetworkPolicyError` cleanly as `NOT_VERIFIED` (`NETWORK_POLICY_BLOCKED`).

## 3. Capability Separation (Offline vs Network-Dependent)

| Capability | Status (Default / No Egress Infra) | Enforcement Mechanism |
|---|---|---|
| **Offline / Static Scanners (`static`)** | **AVAILABLE** (local Docker worker) | Strictly `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --user=1000:1000` with `ExecutionContext` labels. |
| **Network-Dependent Container Scanners (`dynamic` CLI)** | **UNAVAILABLE / `NOT_VERIFIED` (`NETWORK_POLICY_BLOCKED`)** | Denied unless operator provisions both a Docker `--internal` network (`Internal=true`) and a dual-homed reachable egress proxy (`SCANNER_NETWORK_POLICY_MODE=egress_proxy`). |
| **Compose `worker` Container (`cap_drop: ALL`)** | **UNAVAILABLE** (`isolation_verified: false`) | Unprivileged `bwrap` namespace creation fails functional check; fails closed when `EXECUTION_ENABLED=true` (`WP-01AR` confirmed). |
