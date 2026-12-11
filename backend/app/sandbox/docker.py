"""Docker/Podman hardened disposable container sandbox implementation (Architecture §5, ADR-002, WO-03)."""
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Tuple, Optional, Dict, Any

from app.core.config import is_production_environment, settings
from app.core.limits import limits
from app.sandbox.base import SandboxEngine

_RESERVED_INSECURE_NETWORKS = frozenset({"bridge", "host", "default", "docker0"})
_SAFE_NETWORK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_UNAUTHORIZED_NETWORK_OVERRIDE_KEYS = frozenset({
    "extra_networks",
    "networks",
    "additional_networks",
    "add_host",
    "extra_hosts",
    "network_mode",
    "links",
    "pid_mode",
    "ipc_mode",
    "uts_mode",
    "privileged",
    "cap_add",
})

ANSI_ESCAPE_REGEX = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def strip_terminal_escapes(text: str) -> str:
    """Sanitize scanner output by stripping terminal color/control sequences."""
    if not text:
        return ""
    return ANSI_ESCAPE_REGEX.sub("", text)


class DockerSandbox(SandboxEngine):
    """
    Hardened disposable container execution backend (WO-03).
    Enforces Architecture §5 + WO-03 sandbox constraints:
    - --read-only root filesystem
    - --network=none (Zero network egress by default)
    - --cap-drop=ALL
    - --security-opt=no-new-privileges:true
    - --user=1000:1000 (Non-root)
    - -v <worktree>:/repo:ro (No other host mounts)
    - --tmpfs /tmp:rw,noexec,nosuid,size=100m
    - --memory, --cpus, --pids-limit
    - Named container (--name) with forced rm cleanup in finally/timeout
    """

    def __init__(self, default_image: str = "python:3.11-slim", runtime: Optional[str] = None):
        self.default_image = default_image
        self.runtime = runtime
        self._binary = shutil.which("docker") or shutil.which("podman")

    @property
    def name(self) -> str:
        return "docker"

    def is_available(self) -> bool:
        if not self._binary:
            return False
        for attempt in range(2):
            try:
                res = subprocess.run(
                    [self._binary, "version", "--format", "{{.Server.Version}}"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                )
                if res.returncode == 0:
                    return True
            except subprocess.TimeoutExpired:
                if attempt == 0:
                    continue
                return False
            except Exception:
                return False
        return False

    def inspect_network_internal(self, network_name: str) -> tuple[bool, str]:
        """
        Inspect Docker/Podman network metadata and verify strict `--internal` isolation (`Internal=true`).
        Fails closed if the network name is reserved, invalid, nonexistent, non-internal, or inspection fails.
        """
        net = str(network_name or "").strip().lower()
        if (
            not net
            or net == "none"
            or net in _RESERVED_INSECURE_NETWORKS
            or "," in net
            or ":" in net
            or not _SAFE_NETWORK_NAME_RE.fullmatch(net)
        ):
            return False, f"Prohibited or invalid container network name '{network_name}'."

        exe = self._binary or shutil.which("docker") or shutil.which("podman")
        if not exe:
            return False, "Container runtime binary is unavailable to verify network internal isolation."

        try:
            proc = subprocess.run(
                [exe, "network", "inspect", net],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
            )
        except Exception as exc:
            return False, f"Container network inspection failed for '{net}': {type(exc).__name__}."

        if proc.returncode != 0:
            return False, f"Docker network '{net}' does not exist or could not be inspected (exit={proc.returncode})."

        try:
            parsed = json.loads(proc.stdout)
        except Exception:
            return False, f"Malformed network inspection output for '{net}'."

        if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
            return False, f"Unexpected empty network inspection response for '{net}'."

        info = parsed[0]
        driver = str(info.get("Driver") or "").strip().lower()
        if driver in ("host", "null", "ipvlan", "macvlan"):
            return False, f"Container network '{net}' uses prohibited driver '{driver}'."
        if info.get("Internal") is not True:
            return False, f"Container network '{net}' lacks '--internal' isolation (Internal={info.get('Internal')!r})."
        return True, f"Docker internal network '{net}' verified (Internal=true)."

    def build_container_cmd(
        self,
        command_args: list[str],
        worktree_dir: Path,
        image: Optional[str] = None,
        limits_override: Optional[Dict[str, Any]] = None,
        container_name: Optional[str] = None,
    ) -> list[str]:
        target_image = image or self.default_image
        overrides = limits_override or {}
        for bad_key in _UNAUTHORIZED_NETWORK_OVERRIDE_KEYS:
            if overrides.get(bad_key) not in (None, False, "", [], ()):
                raise ValueError(f"Unauthorized container network or privilege override '{bad_key}'.")

        memory = overrides.get("memory", "512m")
        cpus = overrides.get("cpus", 1.0)
        pids = overrides.get("pids", 64)
        network = str(overrides.get("network", "none") or "none").strip().lower()
        if "," in network or ":" in network or any(ch.isspace() for ch in network):
            raise ValueError(f"Prohibited sandbox container network specification '{network}'.")

        enforce_internal = bool(overrides.get("enforce_egress_policy", False)) or is_production_environment()
        if network != "none":
            if network == "bridge":
                if enforce_internal:
                    raise ValueError(
                        "Prohibited sandbox container network mode 'bridge': production/egress-policy requires '--network=none' or a verified '--internal' egress network."
                    )
            elif network in _RESERVED_INSECURE_NETWORKS:
                raise ValueError(f"Prohibited sandbox container network mode '{network}'.")
            else:
                ok_net, net_reason = self.inspect_network_internal(network)
                if not ok_net:
                    raise ValueError(net_reason)
        tmpfs_size = str(overrides.get("tmpfs_size", "100m"))
        tmpfs_exec = bool(overrides.get("tmpfs_exec", False))
        tmpfs_mode = "exec" if tmpfs_exec else "noexec"

        from app.execution.context import get_current_execution_context

        active_ctx = get_current_execution_context()
        if active_ctx is not None:
            active_ctx.validate()
            job_id = active_ctx.job_id
            worker_id = active_ctx.worker_id
            lease_id = active_ctx.lease_id
            attempt_val = str(active_ctx.attempt)
        else:
            job_id = str(overrides.get("job_id") or "").strip()
            worker_id = str(overrides.get("worker_id") or "").strip()
            lease_id = str(overrides.get("lease_id") or "").strip()
            raw_attempt = overrides.get("attempt")
            attempt_val = str(raw_attempt).strip() if raw_attempt is not None else ""

        worktree_abs = str(worktree_dir.resolve())
        cmd = [
            self._binary or "docker",
            "run", "--rm",
            "--read-only",
            "--label", "securescan.managed=true",
            f"--network={network}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=1000:1000",
            "-v", f"{worktree_abs}:/repo:ro",
            "--tmpfs", f"/tmp:rw,{tmpfs_mode},nosuid,size={tmpfs_size}",
            "-e", "HOME=/tmp",
            "-w", "/repo",
            f"--memory={memory}",
            f"--cpus={cpus}",
            f"--pids-limit={pids}",
            "--ulimit", "nofile=1024:1024",
        ]
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", job_id):
            cmd.extend(["--label", f"securescan.job_id={job_id}"])
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", worker_id):
            cmd.extend(["--label", f"securescan.worker_id={worker_id}"])
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", lease_id):
            cmd.extend(["--label", f"securescan.lease_id={lease_id}"])
        if re.fullmatch(r"[0-9]{1,8}", attempt_val):
            cmd.extend(["--label", f"securescan.attempt={attempt_val}"])
        shm_size = overrides.get("shm_size")
        if shm_size:
            cmd.append(f"--shm-size={shm_size}")
        for entry in overrides.get("extra_tmpfs") or ():
            entry_str = str(entry).strip()
            if re.fullmatch(r"/[a-zA-Z0-9._/-]+(?::[a-zA-Z0-9,=_-]+)?", entry_str):
                mount_spec = entry_str if ":" in entry_str else f"{entry_str}:rw,noexec,nosuid,size=128m"
                cmd.extend(["--tmpfs", mount_spec])
        cache_volume = overrides.get("cache_volume")
        if isinstance(cache_volume, dict):
            vol_name = str(cache_volume.get("name", "")).strip()
            vol_target = str(cache_volume.get("target", "")).strip()
            vol_ro = "ro" if cache_volume.get("readonly", True) else "rw"
            if re.fullmatch(r"[a-zA-Z0-9._-]+", vol_name) and re.fullmatch(r"/[a-zA-Z0-9._/-]+", vol_target):
                cmd.extend(["-v", f"{vol_name}:{vol_target}:{vol_ro}"])
        elif isinstance(cache_volume, str):
            cv_str = cache_volume.strip()
            if re.fullmatch(r"[a-zA-Z0-9._-]+:/[a-zA-Z0-9._/-]+(?::(?:ro|rw))?", cv_str):
                if cv_str.count(":") == 1:
                    cv_str = f"{cv_str}:ro"
                cmd.extend(["-v", cv_str])
        for env_name in overrides.get("env_passthrough") or ():
            var = str(env_name).strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var):
                # Pass variable name only; value is inherited from subprocess env (AGENTS.md §7).
                cmd.extend(["-e", var])
        for env_name in sorted((overrides.get("env_values") or {}).keys()):
            var = str(env_name).strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var) and f"{var}" not in (overrides.get("env_passthrough") or ()):
                cmd.extend(["-e", var])
        if container_name:
            cmd.extend(["--name", container_name])
        if self.runtime:
            cmd.extend(["--runtime", self.runtime])
        cmd.append(target_image)
        cmd.extend(command_args)
        return cmd

    def cleanup_container(self, container_name: str) -> bool:
        """Force-remove a disposable container if still running (timeout/cancel/crash)."""
        if not self._binary or not container_name:
            return False
        try:
            subprocess.run(
                [self._binary, "rm", "-f", container_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            return True
        except Exception:
            return False

    def list_managed_containers(self) -> list[str]:
        """List container IDs/names started by SecureScan (`securescan.managed=true`)."""
        if not self._binary:
            return []
        try:
            proc = subprocess.run(
                [self._binary, "ps", "-a", "--filter", "label=securescan.managed=true", "--format", "{{.Names}}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=5,
            )
            if proc.returncode != 0:
                return []
            return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        except Exception:
            return []

    def list_managed_containers_with_metadata(self) -> list[dict[str, str]]:
        """List managed SecureScan containers with authoritative job/worker/lease labels."""
        if not self._binary:
            return []
        fmt = (
            "{{.Names}}|{{.Label \"securescan.job_id\"}}|{{.Label \"securescan.worker_id\"}}"
            "|{{.Label \"securescan.lease_id\"}}|{{.Label \"securescan.attempt\"}}|{{.State}}"
        )
        try:
            proc = subprocess.run(
                [self._binary, "ps", "-a", "--filter", "label=securescan.managed=true", "--format", fmt],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=5,
            )
            if proc.returncode != 0:
                return []
            items: list[dict[str, str]] = []
            for raw_line in proc.stdout.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                parts = (line.split("|") + ["", "", "", "", "", ""])[:6]
                items.append({
                    "name": parts[0].strip(),
                    "job_id": parts[1].strip(),
                    "worker_id": parts[2].strip(),
                    "lease_id": parts[3].strip(),
                    "attempt": parts[4].strip(),
                    "state": parts[5].strip().lower(),
                })
            return items
        except Exception:
            return []

    def cleanup_job_containers(
        self,
        job_id: str,
        *,
        worker_id: str | None = None,
        lease_id: str | None = None,
        attempt: int | None = None,
    ) -> list[str]:
        """Remove managed containers owned by a specific job (and optionally worker/lease/attempt)."""
        clean_job = str(job_id or "").strip()
        if not clean_job or not self._binary:
            return []
        removed: list[str] = []
        meta_rows = self.list_managed_containers_with_metadata()
        for row in meta_rows:
            if row["job_id"] != clean_job:
                continue
            if worker_id and row["worker_id"] and row["worker_id"] != worker_id:
                continue
            if lease_id and row["lease_id"] and row["lease_id"] != lease_id:
                continue
            if attempt is not None and row["attempt"] and row["attempt"] != str(attempt):
                continue
            if self.cleanup_container(row["name"]):
                removed.append(row["name"])
        return removed

    def cleanup_orphaned_containers(
        self,
        *,
        active_leases: dict[str, str] | None = None,
        own_worker_id: str | None = None,
    ) -> list[str]:
        """
        Force-remove stale or orphaned SecureScan-managed containers while preserving
        active workloads belonging to peer workers holding valid leases.
        """
        removed: list[str] = []
        meta_rows = self.list_managed_containers_with_metadata()
        meta_by_name = {row["name"]: row for row in meta_rows if row.get("name")}
        for cname in self.list_managed_containers():
            info = meta_by_name.get(cname)
            if info is not None:
                c_job = info["job_id"]
                c_worker = info["worker_id"]
                c_lease = info["lease_id"]
                c_state = info["state"]
                if active_leases is not None:
                    active_lease_id = active_leases.get(c_job)
                    if active_lease_id:
                        if not c_lease or c_lease == active_lease_id:
                            # Never terminate another or valid active leased workload during housekeeping.
                            if c_state == "running" and (not own_worker_id or c_worker != own_worker_id):
                                continue
                            if c_lease == active_lease_id and c_state == "running":
                                continue
                if not c_job and c_state == "running" and c_worker and own_worker_id and c_worker != own_worker_id:
                    continue
            if self.cleanup_container(cname):
                removed.append(cname)
        return removed

    def execute(
        self,
        cmd: list[str],
        worktree_dir: Path,
        timeout_seconds: Optional[int] = None,
        limits_override: Optional[Dict[str, Any]] = None,
        image: Optional[str] = None,
        container_name: Optional[str] = None,
    ) -> Tuple[int, str, str, int]:
        timeout = timeout_seconds or limits.SCANNER_TOOL_TIMEOUT_SECONDS
        cname = container_name or f"securescan-job-{uuid.uuid4().hex[:12]}"
        container_cmd = self.build_container_cmd(
            cmd,
            worktree_dir,
            image=image,
            limits_override=limits_override,
            container_name=cname,
        )
        start_time = time.time()
        child_env = os.environ.copy()
        extra_env = (limits_override or {}).get("env_values") or {}
        if isinstance(extra_env, dict):
            for k, v in extra_env.items():
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(k)) and v is not None:
                    child_env[str(k)] = str(v)

        try:
            proc = subprocess.run(
                container_cmd,
                cwd=str(worktree_dir),
                env=child_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
            )
            duration_ms = int((time.time() - start_time) * 1000)
            return (
                proc.returncode,
                strip_terminal_escapes(proc.stdout),
                strip_terminal_escapes(proc.stderr),
                duration_ms,
            )
        except subprocess.TimeoutExpired:
            self.cleanup_container(cname)
            duration_ms = int((time.time() - start_time) * 1000)
            return -1, "", f"Docker execution timed out after {timeout} seconds", duration_ms
        except Exception as exc:
            self.cleanup_container(cname)
            duration_ms = int((time.time() - start_time) * 1000)
            return -1, "", f"Docker execution failed: {exc}", duration_ms
