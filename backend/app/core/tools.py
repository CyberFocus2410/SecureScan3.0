"""Centralized CLI security scanner tool resolver, downloader, and verification engine."""
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional, Tuple

import yaml

logger = logging.getLogger(__name__)

# Base directories
BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
BIN_DIR = BACKEND_DIR / ".bin"
MANAGED_BINARIES = frozenset({
    "gitleaks", "trufflehog", "osv-scanner", "syft", "trivy", "hadolint", "zizmor", "actionlint", "gosec",
})


def _managed_binary(name: str) -> str | None:
    """Accept managed binaries only from build install locations with a matching receipt."""
    lock_path = BACKEND_DIR / "tools.lock"
    if not lock_path.is_file():
        lock_path = BACKEND_DIR.parent / "tools.lock"
    try:
        locked = yaml.safe_load(lock_path.read_text(encoding="utf-8"))["tools"][name]["sha256"]
    except (OSError, KeyError, TypeError, yaml.YAMLError):
        return None
    for directory in (Path("/usr/local/bin"), BIN_DIR):
        path = directory / name
        receipt = directory / f".{name}.verified.json"
        try:
            if not path.is_file() or path.is_symlink() or receipt.is_symlink() or not os.access(path, os.X_OK):
                continue
            with receipt.open(encoding="utf-8") as stream:
                data = json.loads(stream.read(1024))
            if data.get("artifact_sha256") != locked.lower():
                continue
            if path.stat().st_size > 512 * 1024 * 1024:
                continue
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() == data.get("executable_sha256"):
                    return str(path)
        except (OSError, ValueError, AttributeError, TypeError):
            continue
    return None

def find_cli_tool(binary_name: str) -> Optional[str]:
    """
    Find full executable path for a CLI tool across standard PATH, .bin, and local user directories.
    Handles Windows (.exe) and POSIX binary extensions.
    """
    if binary_name in MANAGED_BINARIES:
        return _managed_binary(binary_name)

    # 1. Standard shutil.which lookup
    found = shutil.which(binary_name)
    if found:
        return found

    # 2. Candidate directory inspection
    names_to_try = [binary_name]
    if sys.platform == "win32" and not binary_name.endswith(".exe"):
        names_to_try.append(f"{binary_name}.exe")

    candidates = [
        BIN_DIR,
        Path(sys.prefix) / "bin",
        Path(sys.prefix) / "Scripts",
        Path("/usr/local/bin"),
        Path("/usr/bin"),
        Path("/bin"),
    ]

    for candidate_dir in candidates:
        for name in names_to_try:
            target = candidate_dir / name
            if target.is_file() and (sys.platform == "win32" or os.access(target, os.X_OK)):
                return str(target)

    return None


def check_cli_tool(binary_name: str, version_arg: str = "--version") -> Tuple[bool, Optional[str]]:
    """
    Check whether a binary is available and executable, returning (is_available, version_line).
    Safe, fast, and non-blocking with 3s timeout.
    """
    path = find_cli_tool(binary_name)
    if not path:
        return False, None

    try:
        proc = subprocess.run(
            [path, version_arg],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3
        )
        if proc.returncode != 0:
            return False, None
        output = (proc.stdout or proc.stderr or "").strip()
        version_line = output.splitlines()[0] if output else "installed"
        return True, version_line[:60]
    except Exception as exc:
        logger.debug("Executing %s %s failed: %s", path, version_arg, exc)
        return False, None


def ensure_tools_installed(force: bool = False) -> None:
    """Reject runtime downloads; installation is a verified build-time operation."""
    if force:
        raise RuntimeError("Install binary tools with the verified build-time installer.")
