"""Sandbox backend abstraction module (Architecture §5, ADR-002)."""
import logging
from typing import Optional

from app.core.config import settings
from app.sandbox.base import SandboxEngine, SandboxUnavailableError
from app.sandbox.docker import DockerSandbox
from app.sandbox.bubblewrap import BubblewrapSandbox
from app.sandbox.subprocess_dev import SubprocessDevSandbox
from app.sandbox.hosted_container import HostedContainerSandbox

logger = logging.getLogger(__name__)

__all__ = [
    "SandboxEngine",
    "SandboxUnavailableError",
    "DockerSandbox",
    "BubblewrapSandbox",
    "SubprocessDevSandbox",
    "HostedContainerSandbox",
    "get_sandbox_engine",
]

def get_sandbox_engine(force_backend: Optional[str] = None) -> SandboxEngine:
    """Select an installed backend independently of assessment authorization."""
    is_prod = (getattr(settings, "ENVIRONMENT", "") or "").strip().lower() in ("production", "prod")
    if is_prod and getattr(settings, "SANDBOX_ALLOW_HOSTED_SUBPROCESS", False):
        raise SandboxUnavailableError(
            "SANDBOX_ALLOW_HOSTED_SUBPROCESS cannot be enabled in production. Fail-closed policy enforced."
        )
    backend_choice = (force_backend or getattr(settings, "SANDBOX_BACKEND", "auto")).lower()
    if backend_choice not in {"docker", "bubblewrap", "auto"}:
        raise SandboxUnavailableError(f"Sandbox backend '{backend_choice}' is disabled.")

    sandbox_image = getattr(settings, "SANDBOX_IMAGE", "python:3.11-slim")

    if backend_choice == "docker":
        engine = DockerSandbox(default_image=sandbox_image)
        if not engine.is_available():
            raise SandboxUnavailableError("Docker sandbox requested but docker/podman daemon is unavailable.")
        return engine

    if backend_choice == "bubblewrap":
        engine = BubblewrapSandbox()
        if not engine.is_available():
            raise SandboxUnavailableError("Bubblewrap sandbox requested but bwrap/nsjail binary is unavailable.")
        return engine

    # auto resolution
    docker = DockerSandbox(default_image=sandbox_image)
    if docker.is_available():
        logger.info("Auto-selected Docker sandbox engine.")
        return docker

    bwrap = BubblewrapSandbox()
    if bwrap.is_available():
        logger.info("Auto-selected Bubblewrap sandbox engine.")
        return bwrap

    raise SandboxUnavailableError("No sandbox backend is available. Fail-closed policy enforced.")
