"""Sandboxed container execution runner (Architecture §5, NFR-03, ADR-002)."""
from app.core.assessment_execution import execution_capabilities, require_static_execution
from functools import lru_cache
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, List, Optional, Tuple
from urllib.parse import urlparse

from app.core.config import is_production_environment, settings
from app.core.limits import limits
from app.core.errors import SecureScanException, ErrorCode
from app.core.safe_fetch import assert_safe_target_url
from app.execution.context import ExecutionContext, ExecutionContextError, get_current_execution_context
from app.sandbox import get_sandbox_engine, SandboxUnavailableError
from app.sandbox.base import ExecutionOwnershipError, ScannerNetworkPolicyError

# ANSI terminal escape sequence cleaner
ANSI_ESCAPE_REGEX = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def strip_terminal_escapes(text: str) -> str:
    """Sanitize scanner output by stripping terminal color/control sequences."""
    if not text:
        return ""
    return ANSI_ESCAPE_REGEX.sub("", text)


def build_sandbox_docker_cmd(
    image: str,
    worktree_dir: Path,
    command_args: list[str],
    memory_limit: str = "1g",
    cpu_limit: float = 1.5,
    pids_limit: int = 100
) -> list[str]:
    """
    Construct safe, isolated Docker CLI command enforcing Architecture §5 sandbox:
    - --network=none (Zero network egress)
    - --cap-drop=ALL
    - --security-opt=no-new-privileges:true
    - --user=1000:1000 (Non-root)
    - --read-only volume mount for repository code
    - --tmpfs for scratch output
    """
    worktree_abs = str(worktree_dir.resolve())

    cmd = [
        "docker", "run", "--rm",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=1000:1000",
        "-v", f"{worktree_abs}:/repo:ro",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=100m",
        "-w", "/repo",
        f"--memory={memory_limit}",
        f"--cpus={cpu_limit}",
        f"--pids-limit={pids_limit}",
        image
    ]
    cmd.extend(command_args)
    return cmd


def is_docker_sandbox_active() -> bool:
    """Return True when static execution is enabled and the active sandbox engine is Docker."""
    if execution_capabilities().get("static") != "AVAILABLE":
        return False
    try:
        return get_sandbox_engine().name == "docker"
    except SandboxUnavailableError:
        return False


_TOOL_IMAGE_CACHE: set[tuple[str, str, str]] = set()


def _check_tool_in_image(binary: str, image: str, tool_name: str) -> bool:
    key = (binary, image, tool_name)
    if key in _TOOL_IMAGE_CACHE:
        return True
    try:
        res = subprocess.run(
            [binary, "run", "--rm", "--entrypoint", "which", image, tool_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        if res.returncode == 0:
            _TOOL_IMAGE_CACHE.add(key)
            return True
        return False
    except Exception:
        return False


def sandbox_tool_available(tool_name: str, image: str | None = None) -> bool:
    """Verify whether `tool_name` is installed inside the active Docker sandbox image."""
    if not is_docker_sandbox_active():
        return False
    if not re.fullmatch(r"[a-z0-9._-]+", tool_name):
        return False
    binary = shutil.which("docker") or shutil.which("podman")
    if not binary:
        return False
    target_image = image or getattr(settings, "SANDBOX_IMAGE", "python:3.11-slim")
    return _check_tool_in_image(binary, target_image, tool_name)


def batch_check_tools_in_image(image: str, tool_names: list[str]) -> dict[str, bool]:
    """Probe multiple binaries inside a container image in a single container invocation."""
    if not is_docker_sandbox_active() or not tool_names:
        return {}
    binary = shutil.which("docker") or shutil.which("podman")
    if not binary:
        return {}
    valid = [t for t in dict.fromkeys(tool_names) if re.fullmatch(r"[a-z0-9._-]+", t)]
    if not valid:
        return {}
    if all((binary, image, t) in _TOOL_IMAGE_CACHE for t in valid):
        return {t: True for t in valid}
    probe_list = " ".join(valid)
    try:
        res = subprocess.run(
            [
                binary, "run", "--rm", "--entrypoint", "sh", image, "-c",
                f'for t in {probe_list}; do command -v "$t" >/dev/null 2>&1 && echo "OK:$t" || echo "NO:$t"; done',
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=25,
        )
        if res.returncode != 0:
            return {}
        found: dict[str, bool] = {}
        for line in (res.stdout or "").splitlines():
            if line.startswith("OK:"):
                t = line[3:].strip()
                found[t] = True
                _TOOL_IMAGE_CACHE.add((binary, image, t))
            elif line.startswith("NO:"):
                t = line[3:].strip()
                found[t] = False
        return found
    except Exception:
        return {}


_IMAGE_INSPECT_CACHE: set[tuple[str, str]] = set()


def image_available(image: str) -> bool:
    """Return True if the specified container image is present locally."""
    if not is_docker_sandbox_active():
        return False
    if not image or not re.fullmatch(r"[a-zA-Z0-9._:/@-]+", image):
        return False
    binary = shutil.which("docker") or shutil.which("podman")
    if not binary:
        return False
    key = (binary, image)
    if key in _IMAGE_INSPECT_CACHE:
        return True
    try:
        res = subprocess.run(
            [binary, "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        if res.returncode == 0:
            _IMAGE_INSPECT_CACHE.add(key)
            return True
        return False
    except Exception:
        return False


_SAFE_EGRESS_NET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_BLOCKED_EGRESS_NET_NAMES = frozenset({"none", "bridge", "host", "default", "docker0"})
_LOOPBACK_PROXY_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_UNAUTHORIZED_OVERRIDE_KEYS = frozenset({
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


def _validate_proxy_url(proxy_url: str) -> tuple[str, str, int]:
    """Validate egress proxy URL structure cleanly without trusting it as enforcement."""
    raw = str(proxy_url or "").strip()
    if not raw or len(raw) > 512:
        raise ScannerNetworkPolicyError("Network-enabled container execution denied: invalid or missing SCANNER_EGRESS_PROXY_URL.")
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme not in ("http", "https") or not host:
        raise ScannerNetworkPolicyError("Network-enabled container execution denied: SCANNER_EGRESS_PROXY_URL must use http(s):// with a valid hostname.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ScannerNetworkPolicyError("Network-enabled container execution denied: embedded proxy credentials, queries, or fragments are forbidden.")
    if host in _LOOPBACK_PROXY_HOSTS or host.endswith(".localhost"):
        raise ScannerNetworkPolicyError("Network-enabled container execution denied: loopback proxy addresses are unreachable inside '--internal' containers.")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ScannerNetworkPolicyError("Network-enabled container execution denied: invalid SCANNER_EGRESS_PROXY_URL port.") from exc
    if not (1 <= port <= 65535):
        raise ScannerNetworkPolicyError("Network-enabled container execution denied: SCANNER_EGRESS_PROXY_URL port out of range.")
    return f"{scheme}://{host}:{port}", host, int(port)


def probe_proxy_connectivity(
    proxy_host: str,
    proxy_port: int,
    *,
    docker_network: str,
    sandbox: Any | None = None,
) -> tuple[bool, str]:
    """Verify the egress proxy is actively reachable inside the `--internal` container network."""
    sb = sandbox or get_sandbox_engine()
    exe = getattr(sb, "_binary", None) or shutil.which("docker") or shutil.which("podman")
    if not exe:
        return False, "Container runtime unavailable to verify egress proxy reachability."
    image = getattr(sb, "default_image", None) or settings.SANDBOX_IMAGE
    probe_cmd = [
        exe,
        "run",
        "--rm",
        f"--network={docker_network}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=1000:1000",
        "--memory=128m",
        "--cpus=0.5",
        "--pids-limit=16",
        image,
        "python3",
        "-c",
        "import socket,sys; s=socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2); s.close()",
        proxy_host,
        str(proxy_port),
    ]
    try:
        proc = subprocess.run(probe_cmd, capture_output=True, text=True, timeout=10)
    except Exception as exc:
        return False, f"Egress proxy connectivity verification failed: {type(exc).__name__}."
    if proc.returncode != 0:
        return False, f"Configured egress proxy '{proxy_host}:{proxy_port}' is unreachable from internal network '{docker_network}'."
    return True, f"Verified egress proxy '{proxy_host}:{proxy_port}' reachable on '{docker_network}'."


def verify_scanner_egress_infrastructure(*, sandbox: Any | None = None) -> tuple[bool, str, tuple[str, dict[str, str]] | None]:
    """Verify both `--internal` Docker network isolation and live proxy reachability before approving egress."""
    mode = (getattr(settings, "SCANNER_NETWORK_POLICY_MODE", "deny") or "deny").strip().lower()
    if mode != "egress_proxy":
        return (
            False,
            "Network-enabled container execution denied: enforceable egress proxy policy is unavailable "
            f"(SCANNER_NETWORK_POLICY_MODE={mode!r}).",
            None,
        )
    try:
        clean_proxy_url, proxy_host, proxy_port = _validate_proxy_url(getattr(settings, "SCANNER_EGRESS_PROXY_URL", "") or "")
    except ScannerNetworkPolicyError as exc:
        return False, str(exc), None

    docker_net = (getattr(settings, "SCANNER_EGRESS_DOCKER_NETWORK", "") or "").strip().lower()
    if (
        not docker_net
        or docker_net in _BLOCKED_EGRESS_NET_NAMES
        or "," in docker_net
        or ":" in docker_net
        or not _SAFE_EGRESS_NET_RE.fullmatch(docker_net)
    ):
        return (
            False,
            f"Network-enabled container execution denied: invalid SCANNER_EGRESS_DOCKER_NETWORK '{docker_net}'.",
            None,
        )

    sb = sandbox or get_sandbox_engine()
    if getattr(sb, "name", "") != "docker" or not hasattr(sb, "inspect_network_internal"):
        return False, "Network-enabled container execution requires Docker internal-network verification.", None

    ok_net, net_reason = sb.inspect_network_internal(docker_net)
    if not ok_net:
        return False, net_reason, None

    ok_proxy, proxy_reason = probe_proxy_connectivity(proxy_host, proxy_port, docker_network=docker_net, sandbox=sb)
    if not ok_proxy:
        return False, proxy_reason, None

    proxy_env = {
        "HTTP_PROXY": clean_proxy_url,
        "HTTPS_PROXY": clean_proxy_url,
        "ALL_PROXY": clean_proxy_url,
        "NO_PROXY": "",
    }
    return True, net_reason, (docker_net, proxy_env)


def resolve_scanner_network_policy(
    allow_network: bool,
    *,
    target_url: str | None = None,
    sandbox: Any | None = None,
) -> tuple[str, dict[str, str]]:
    """
    Resolve container network mode and proxy environment from centralized security policy.
    Static workloads remain `--network=none`. Network-enabled workloads fail closed unless
    both a `--internal` Docker network (`Internal=true`) AND a reachable egress proxy are verified.
    """
    if not allow_network:
        return "none", {}

    ok, reason, cfg = verify_scanner_egress_infrastructure(sandbox=sandbox)
    if not ok or cfg is None:
        raise ScannerNetworkPolicyError(reason)

    if target_url:
        assert_safe_target_url(target_url)

    return cfg


def execute_sandboxed_command(
    cmd: list[str],
    worktree_dir: Path,
    timeout_seconds: int | None = None,
    *,
    allow_network: bool = False,
    image: str | None = None,
    env_passthrough: list[str] | tuple[str, ...] | None = None,
    limits_override: dict | None = None,
    docker_opts: dict | None = None,
    execution_context: ExecutionContext | None = None,
    target_url: str | None = None,
) -> Tuple[int, str, str, int]:
    """
    Execute scanner command through active sandbox engine (Docker, Bubblewrap, or SubprocessDev).
    Enforces timeout, resource constraints, terminal escape stripping, and production fail-closed.
    Returns (returncode, stdout, stderr, duration_ms).
    """
    require_static_execution()
    bound_ctx = get_current_execution_context()
    effective_ctx = execution_context or bound_ctx
    if effective_ctx is not None:
        try:
            effective_ctx.validate()
        except ExecutionContextError as exc:
            raise ExecutionOwnershipError(str(exc)) from exc
    elif is_production_environment():
        role = (getattr(settings, "SECURESCAN_PROCESS_ROLE", "") or "").strip().lower()
        if role == "worker":
            raise ExecutionOwnershipError(
                "Production worker execution rejected: missing authoritative ExecutionContext."
            )

    for source_map in (docker_opts, limits_override):
        if not isinstance(source_map, dict):
            continue
        for bad_key in _UNAUTHORIZED_OVERRIDE_KEYS:
            if source_map.get(bad_key) not in (None, False, "", [], ()):
                raise ScannerNetworkPolicyError(f"Unauthorized container override '{bad_key}' rejected.")
        req_net = source_map.get("network")
        if req_net is not None:
            req_net_norm = str(req_net).strip().lower()
            if not allow_network and req_net_norm != "none":
                raise ScannerNetworkPolicyError(
                    f"Unauthorized container network escalation '{req_net}' rejected on offline scan."
                )
            if allow_network and req_net_norm in _BLOCKED_EGRESS_NET_NAMES:
                raise ScannerNetworkPolicyError(f"Prohibited container network '{req_net}' rejected.")

    engine = get_sandbox_engine()
    net_mode, proxy_env = resolve_scanner_network_policy(allow_network, target_url=target_url, sandbox=engine)
    if engine.name == "docker":
        merged_limits: dict = {}
        if docker_opts:
            merged_limits.update(docker_opts)
        if limits_override:
            merged_limits.update(limits_override)
        merged_limits["network"] = net_mode
        merged_limits["enforce_egress_policy"] = True
        if proxy_env:
            existing_vals = dict(merged_limits.get("env_values") or {})
            existing_vals.update(proxy_env)
            merged_limits["env_values"] = existing_vals
        if effective_ctx is not None:
            merged_limits.update(effective_ctx.to_limits_metadata())
        if env_passthrough:
            merged_limits["env_passthrough"] = list(env_passthrough)
        return engine.execute(
            cmd,
            worktree_dir,
            timeout_seconds=timeout_seconds,
            limits_override=merged_limits or None,
            image=image,
        )
    return engine.execute(cmd, worktree_dir, timeout_seconds=timeout_seconds)
