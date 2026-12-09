"""Docker/Podman hardened disposable container sandbox implementation (Architecture §5, ADR-002, WO-03)."""
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Tuple, Optional, Dict, Any

from app.core.limits import limits
from app.sandbox.base import SandboxEngine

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
        memory = overrides.get("memory", "512m")
        cpus = overrides.get("cpus", 1.0)
        pids = overrides.get("pids", 64)
        network = overrides.get("network", "none")

        worktree_abs = str(worktree_dir.resolve())
        cmd = [
            self._binary or "docker",
            "run", "--rm",
            "--read-only",
            f"--network={network}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=1000:1000",
            "-v", f"{worktree_abs}:/repo:ro",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=100m",
            "-e", "HOME=/tmp",
            "-w", "/repo",
            f"--memory={memory}",
            f"--cpus={cpus}",
            f"--pids-limit={pids}",
        ]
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

        try:
            proc = subprocess.run(
                container_cmd,
                cwd=str(worktree_dir),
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
