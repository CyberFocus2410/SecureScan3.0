"""Sandboxed container execution runner (Architecture §5, NFR-03, ADR-002)."""
from app.core.assessment_execution import execution_capabilities, require_static_execution
from functools import lru_cache
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Tuple, Optional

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


def resolve_scanner_network_policy(
    allow_network: bool,
    *,
    target_url: str | None = None,
) -> tuple[str, dict[str, str]]:
    """
    Resolve container network mode and proxy environment from centralized security policy.
    Static workloads remain `--network=none`. Network-enabled workloads fail closed unless
    an explicit enforceable egress proxy policy is active.
    """
    if not allow_network:
        return "none", {}

    mode = (getattr(settings, "SCANNER_NETWORK_POLICY_MODE", "deny") or "deny").strip().lower()
    if mode != "egress_proxy":
        raise ScannerNetworkPolicyError(
            "Network-enabled container execution denied: enforceable egress proxy policy is unavailable "
            f"(SCANNER_NETWORK_POLICY_MODE={mode!r})."
        )

    proxy_url = (getattr(settings, "SCANNER_EGRESS_PROXY_URL", None) or "").strip()
    if not proxy_url or not (proxy_url.startswith("http://") or proxy_url.startswith("https://")):
        raise ScannerNetworkPolicyError(
            "Network-enabled container execution denied: valid SCANNER_EGRESS_PROXY_URL is required."
        )

    if target_url:
        assert_safe_target_url(target_url)

    docker_net = (getattr(settings, "SCANNER_EGRESS_DOCKER_NETWORK", "securescan-egress") or "securescan-egress").strip()
    proxy_env = {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "NO_PROXY": "localhost,127.0.0.1",
    }
    return docker_net, proxy_env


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

    net_mode, proxy_env = resolve_scanner_network_policy(allow_network, target_url=target_url)
    engine = get_sandbox_engine()
    if engine.name == "docker":
        merged_limits: dict = {}
        if docker_opts:
            merged_limits.update(docker_opts)
        if limits_override:
            merged_limits.update(limits_override)
        # Never allow caller-controlled overrides to escalate container networking or forge ownership.
        merged_limits["network"] = net_mode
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
