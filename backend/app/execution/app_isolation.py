"""Dedicated Application Execution Isolation & Engineering Capability Admission (WP-04 Tasks 02, 03, 07).

Security invariants:
- The accepted WP-01 offline scanner sandbox (DockerSandbox) authorizes static code-quality
  analysis (E02) using platform-approved configurations, NOT arbitrary customer repository
  build scripts, application startup commands, or untrusted test suites (E03-E05).
- E03 (Build), E04 (Runtime), and E05 (Functional Testing) execution MUST remain fail-closed
  (UNAVAILABLE / IMPLEMENTED_RESTRICTED) unless a dedicated stronger runtime (Firecracker,
  gVisor, or Kata microVM) is explicitly enabled AND passes functional runtime verification.
- Direct host subprocess execution of untrusted customer code is unconditionally prohibited.
- Dependency acquisition is separated from untrusted execution via read-only versioned offline
  dependency caches (DependencyCachePolicy) with SHA-256 manifest verification.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission
from app.core.assessment_execution import execution_capabilities
from app.core.config import settings


class EngineeringOperation(StrEnum):
    DISCOVERY = "discovery"
    CODE_QUALITY = "code_quality"
    APP_BUILD = "app_build"
    APP_RUNTIME = "app_runtime"
    APP_FUNCTIONAL_TEST = "app_functional_test"


class EngineDisposition(StrEnum):
    OPERATIONAL_VERIFIED = "OPERATIONAL_VERIFIED"
    IMPLEMENTED_RESTRICTED = "IMPLEMENTED_RESTRICTED"
    FIXTURE_VERIFIED = "FIXTURE_VERIFIED"
    CONFIGURATION_REQUIRED = "CONFIGURATION_REQUIRED"
    BLOCKED = "BLOCKED"


_APPROVED_APP_RUNTIMES = frozenset({"firecracker", "gvisor", "kata"})

# Distinct per-backend isolation contracts (Firecracker, gVisor, Kata never share a generic claim).
BACKEND_ISOLATION_CONTRACTS: dict[str, dict[str, Any]] = {
    "firecracker": {
        "isolation_model": "hardware_kvm_microvm",
        "required_host_prereqs": ["/dev/kvm", "verified_guest_kernel", "verified_readonly_rootfs", "jailer"],
        "executor_implemented": False,
    },
    "gvisor": {
        "isolation_model": "userspace_kernel_sentry",
        "required_host_prereqs": ["runsc_oci_runtime", "docker_or_containerd_runsc_handler", "functional_sentry_smoke_test"],
        "executor_implemented": False,
    },
    "kata": {
        "isolation_model": "hardware_vm_oci_runtime",
        "required_host_prereqs": ["/dev/kvm", "kata_runtime_oci_handler", "guest_image_verified", "functional_vm_smoke_test"],
        "executor_implemented": False,
    },
}

# Registered functional microVM executors: empty until a real backend is implemented & functionally verified.
_REGISTERED_APP_EXECUTORS: dict[str, Any] = {}


class AppIsolationProfile(BaseModel):
    """Dedicated trust-boundary specification for arbitrary application execution (E03-E05)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    runtime_class: Literal["firecracker", "gvisor", "kata", "unverified"] = "unverified"
    disposable: Literal[True] = True
    non_root_uid: int = Field(default=65532, ge=1000)
    docker_socket_mounted: Literal[False] = False
    control_plane_credentials_mounted: Literal[False] = False
    source_mount_readonly: Literal[True] = True
    writable_work_dir: str = "/work"
    writable_work_quota_mb: int = Field(default=512, ge=64, le=4096)
    cpu_limit: float = Field(default=1.0, gt=0.0, le=4.0)
    memory_limit_mb: int = Field(default=1024, ge=128, le=8192)
    pids_limit: int = Field(default=128, ge=16, le=512)
    timeout_seconds: int = Field(default=180, ge=5, le=900)
    network_mode: Literal["none"] = "none"
    host_subprocess_allowed: Literal[False] = False


def probe_dedicated_app_runtime() -> tuple[bool, str, str]:
    """Fail-closed probe for a dedicated microVM / hardened application runtime (Firecracker/gVisor/Kata).

    WP-04A BLOCKER-02 invariants:
    - Ordinary Docker containers or host subprocesses NEVER satisfy this prerequisite.
    - Binary presence (`shutil.which`) and `--version` exit 0 NEVER establish readiness.
    - APP_EXECUTION_ENABLED=true and APP_EXECUTION_RUNTIME=<runtime> alone NEVER establish readiness.
    - Requires BOTH a real registered executor implementation for the selected backend AND a
      passing backend-specific functional isolation probe (disposable env, non-root, no docker
      socket, no control-plane creds, network=none, resource limits, teardown).
    """
    enabled = (os.environ.get("APP_EXECUTION_ENABLED", "") or "").strip().lower() in ("1", "true", "yes")
    if not enabled:
        return (
            False,
            "unverified",
            "APP_EXECUTION_ENABLED is disabled; E03-E05 arbitrary application execution remains fail-closed.",
        )

    runtime = (os.environ.get("APP_EXECUTION_RUNTIME", "") or "").strip().lower()
    if runtime not in _APPROVED_APP_RUNTIMES:
        return (
            False,
            "unverified",
            f"Unsupported APP_EXECUTION_RUNTIME='{runtime or 'unset'}'; requires one of {sorted(_APPROVED_APP_RUNTIMES)}.",
        )

    contract = BACKEND_ISOLATION_CONTRACTS.get(runtime, {})
    executor = _REGISTERED_APP_EXECUTORS.get(runtime)
    if not contract.get("executor_implemented") or executor is None:
        return (
            False,
            "unverified",
            (
                f"Dedicated runtime '{runtime}' ({contract.get('isolation_model', 'unknown')}) has no "
                "implemented and functionally verified microVM executor; binary presence or --version alone "
                "cannot authorize E03-E05 application execution (H-015)."
            ),
        )

    # Future path when a real executor is registered: must pass functional isolation verification
    probe_fn = getattr(executor, "verify_functional_isolation", None)
    if not callable(probe_fn):
        return (
            False,
            "unverified",
            f"Registered executor for '{runtime}' lacks mandatory verify_functional_isolation() check.",
        )
    try:
        ok, detail = probe_fn()
        if not ok:
            return False, "unverified", f"Functional isolation probe failed for '{runtime}': {detail}"
    except Exception as exc:
        return False, "unverified", f"Functional isolation probe error for '{runtime}': {type(exc).__name__}"

    return True, runtime, f"Dedicated runtime '{runtime}' executor and functional isolation verified."


def engineering_capabilities(*, require_local_sandbox: bool = False) -> dict[str, dict[str, Any]]:
    """Return authoritative per-capability engineering readiness separate from WP-01 static scanning.

    A static scanner worker never automatically advertises E03-E05 arbitrary execution readiness.
    """
    base_caps = execution_capabilities(require_local_sandbox=require_local_sandbox)
    static_ready = base_caps.get("static") == "AVAILABLE"
    app_rt_ok, app_rt_name, app_rt_reason = probe_dedicated_app_runtime()

    return {
        EngineeringOperation.DISCOVERY.value: {
            "status": "AVAILABLE",
            "engine_id": "E01",
            "disposition": EngineDisposition.OPERATIONAL_VERIFIED.value,
            "isolation": "static_readonly_fs",
            "reason": "Pure static manifest and AST discovery (no repository script execution).",
        },
        EngineeringOperation.CODE_QUALITY.value: {
            "status": "AVAILABLE" if static_ready else "UNAVAILABLE",
            "engine_id": "E02",
            "disposition": (
                EngineDisposition.OPERATIONAL_VERIFIED.value
                if static_ready
                else EngineDisposition.CONFIGURATION_REQUIRED.value
            ),
            "isolation": "wp01_offline_docker_sandbox" if static_ready else "unavailable",
            "reason": (
                "Isolated offline static quality analysis (Ruff --isolated --no-cache, Python AST, Node --check syntax, static tsconfig.json) ready."
                if static_ready
                else "WP-01 static isolation sandbox unavailable."
            ),
        },
        EngineeringOperation.APP_BUILD.value: {
            "status": "AVAILABLE" if (static_ready and app_rt_ok) else "UNAVAILABLE",
            "engine_id": "E03",
            "disposition": (
                EngineDisposition.OPERATIONAL_VERIFIED.value
                if (static_ready and app_rt_ok)
                else EngineDisposition.IMPLEMENTED_RESTRICTED.value
            ),
            "isolation": app_rt_name if app_rt_ok else "microvm_required",
            "reason": app_rt_reason,
        },
        EngineeringOperation.APP_RUNTIME.value: {
            "status": "AVAILABLE" if (static_ready and app_rt_ok) else "UNAVAILABLE",
            "engine_id": "E04",
            "disposition": (
                EngineDisposition.OPERATIONAL_VERIFIED.value
                if (static_ready and app_rt_ok)
                else EngineDisposition.IMPLEMENTED_RESTRICTED.value
            ),
            "isolation": app_rt_name if app_rt_ok else "microvm_required",
            "reason": app_rt_reason,
        },
        EngineeringOperation.APP_FUNCTIONAL_TEST.value: {
            "status": "AVAILABLE" if (static_ready and app_rt_ok) else "UNAVAILABLE",
            "engine_id": "E05",
            "disposition": (
                EngineDisposition.OPERATIONAL_VERIFIED.value
                if (static_ready and app_rt_ok)
                else EngineDisposition.IMPLEMENTED_RESTRICTED.value
            ),
            "isolation": app_rt_name if app_rt_ok else "microvm_required",
            "reason": app_rt_reason,
        },
    }


class AdmissionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    admitted: bool
    operation: str
    reason: str
    isolation_profile: AppIsolationProfile | None = None


def admit_engineering_operation(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str | None,
    project_id: str | None,
    operation: EngineeringOperation,
    require_local_sandbox: bool = False,
) -> AdmissionDecision:
    """Enforce project RBAC + independent engineering capability admission (API/scheduler/worker)."""
    if principal is None or not organization_id or not project_id:
        return AdmissionDecision(
            admitted=False,
            operation=operation.value,
            reason="AUTHORIZATION_REQUIRED: Authenticated tenant/project scope is mandatory.",
        )

    perm = (
        Permission.PROJECT_READ
        if operation == EngineeringOperation.DISCOVERY
        else Permission.ASSESSMENT_EXECUTE
    )
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=perm,
                organization_id=organization_id,
                project_id=project_id,
                resource_type="project",
                resource_id=project_id,
            ),
            not_found_on_deny=True,
        )
    except AuthorizationDeniedError:
        return AdmissionDecision(
            admitted=False,
            operation=operation.value,
            reason=f"AUTHORIZATION_DENIED: Caller lacks {perm.value} on project.",
        )

    caps = engineering_capabilities(require_local_sandbox=require_local_sandbox)
    cap = caps.get(operation.value, {})
    if cap.get("status") != "AVAILABLE":
        return AdmissionDecision(
            admitted=False,
            operation=operation.value,
            reason=f"ISOLATION_UNAVAILABLE: {cap.get('reason', 'Required execution isolation unavailable.')}",
        )

    profile = None
    if operation in (
        EngineeringOperation.APP_BUILD,
        EngineeringOperation.APP_RUNTIME,
        EngineeringOperation.APP_FUNCTIONAL_TEST,
    ):
        rt_ok, rt_name, _ = probe_dedicated_app_runtime()
        if not rt_ok or rt_name not in _APPROVED_APP_RUNTIMES:
            return AdmissionDecision(
                admitted=False,
                operation=operation.value,
                reason="ISOLATION_UNAVAILABLE: Dedicated microVM runtime verification failed.",
            )
        profile = AppIsolationProfile(runtime_class=rt_name)  # type: ignore[arg-type]

    return AdmissionDecision(
        admitted=True,
        operation=operation.value,
        reason="ADMITTED",
        isolation_profile=profile,
    )


@dataclass(frozen=True)
class DependencyCacheStatus:
    ecosystem: str
    available: bool
    cache_path: str | None
    manifest_verified: bool
    reason: str
    read_only_mount: str


def inspect_dependency_cache(ecosystem: str, cache_root: Path | None = None) -> DependencyCacheStatus:
    """Inspect a versioned, read-only offline dependency cache snapshot (WP-04 Task 07).

    Never allows arbitrary outbound network access during untrusted build/test execution.
    """
    eco = ecosystem.strip().lower()
    env_root = os.environ.get("SECURESCAN_DEP_CACHE_DIR", "").strip()
    root = cache_root or (Path(env_root) if env_root else None)
    mount_target = f"/dep-cache/{eco}:ro"

    if root is None or not root.is_dir():
        return DependencyCacheStatus(
            ecosystem=eco,
            available=False,
            cache_path=None,
            manifest_verified=False,
            reason="DEPENDENCY_CACHE_UNAVAILABLE: SECURESCAN_DEP_CACHE_DIR is not configured.",
            read_only_mount=mount_target,
        )

    eco_dir = root / eco
    manifest_file = eco_dir / "manifest.json"
    if not eco_dir.is_dir() or not manifest_file.is_file():
        return DependencyCacheStatus(
            ecosystem=eco,
            available=False,
            cache_path=str(eco_dir),
            manifest_verified=False,
            reason=f"DEPENDENCY_CACHE_UNAVAILABLE: Missing {eco}/manifest.json snapshot.",
            read_only_mount=mount_target,
        )

    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        files_map = manifest.get("files")
        if not isinstance(files_map, dict) or not files_map:
            return DependencyCacheStatus(
                ecosystem=eco,
                available=False,
                cache_path=str(eco_dir),
                manifest_verified=False,
                reason="UNVERIFIED_DEPENDENCY: manifest.json missing non-empty 'files' SHA-256 map.",
                read_only_mount=mount_target,
            )
        for rel_name, expected_sha in files_map.items():
            artifact = (eco_dir / rel_name).resolve()
            if not str(artifact).startswith(str(eco_dir.resolve())) or not artifact.is_file():
                return DependencyCacheStatus(
                    ecosystem=eco,
                    available=False,
                    cache_path=str(eco_dir),
                    manifest_verified=False,
                    reason=f"UNVERIFIED_DEPENDENCY: Missing or out-of-bounds artifact '{rel_name}'.",
                    read_only_mount=mount_target,
                )
            actual_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
            if actual_sha != str(expected_sha).lower():
                return DependencyCacheStatus(
                    ecosystem=eco,
                    available=False,
                    cache_path=str(eco_dir),
                    manifest_verified=False,
                    reason=f"UNVERIFIED_DEPENDENCY: SHA-256 mismatch for '{rel_name}'.",
                    read_only_mount=mount_target,
                )
    except Exception as exc:
        return DependencyCacheStatus(
            ecosystem=eco,
            available=False,
            cache_path=str(eco_dir),
            manifest_verified=False,
            reason=f"UNVERIFIED_DEPENDENCY: Failed to verify manifest: {exc}",
            read_only_mount=mount_target,
        )

    return DependencyCacheStatus(
        ecosystem=eco,
        available=True,
        cache_path=str(eco_dir),
        manifest_verified=True,
        reason="Verified read-only offline dependency cache available.",
        read_only_mount=mount_target,
    )
