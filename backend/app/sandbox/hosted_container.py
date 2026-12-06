"""Hosted PaaS container sandbox engine (Render, Railway, Fly.io, Cloud Run)."""
import re

from app.sandbox.base import SandboxEngine, SandboxUnavailableError

ANSI_ESCAPE_REGEX = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def strip_terminal_escapes(text: str) -> str:
    """Sanitize scanner output by stripping terminal color/control sequences."""
    if not text:
        return ""
    return ANSI_ESCAPE_REGEX.sub("", text)


class HostedContainerSandbox(SandboxEngine):
    """Disabled until job-scoped execution isolation is verified."""

    @property
    def name(self) -> str:
        return "hosted-container"

    def is_available(self) -> bool:
        return False

    def execute(self, cmd, worktree_dir, timeout_seconds=None, limits_override=None):
        raise SandboxUnavailableError("Hosted-container assessment execution is disabled.")
