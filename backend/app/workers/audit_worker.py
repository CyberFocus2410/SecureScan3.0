"""Background audit worker and pipeline state machine orchestrator."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
import contextvars
import hashlib
import inspect
import json
import logging
import os
import socket
import subprocess
from uuid import uuid4
import shutil
from subprocess import TimeoutExpired
from datetime import datetime, date, timedelta
from pathlib import Path
from sqlalchemy.orm import Session

from app.core.assessment_execution import active_isolation_backend, execution_capabilities, UNAVAILABLE_MESSAGE
from app.core.config import settings
from app.core.limits import limits
from app.core.db import SessionLocal
from app.core.security import redact_text
from app.core.storage_paths import audit_worktree_dir, evidence_audit_dir, resolve_existing_upload_dir
from app.core.errors import (
    QuotaExceededError,
    DuplicateActiveAuditError,
    AuditNotFoundError
)
from app.dpdp.live_site_audit import LiveSiteDpdpAuditor
from app.models.models import (
    AuditModel,
    EVIDENCE_REVISION,
    FindingModel,
    RepositoryModel,
    RepositoryAccessModel,
    AuditEventModel,
    ScannerRunModel,
    TargetModel,
    ToolRunModel,
)
from app.services.github_import import (
    clone_shallow_worktree,
    detect_languages_and_frameworks,
    purge_worktree
)
from app.sandbox.base import SandboxUnavailableError
from app.scanners.base import ScannerExecutionResult, RawFinding
from app.services.assessment_outcome import ASSESSMENT_PLAN, TERMINAL_STATES, assess_coverage, applicability_for
from app.scanners.gitleaks import GitleaksAdapter
from app.scanners.semgrep import SemgrepAdapter
from app.scanners.osv import OsvScannerAdapter
from app.scanners.bandit import BanditAdapter
from app.scanners.custom import CustomRulesScanner
from app.scanners.trufflehog import TruffleHogAdapter
from app.scanners.iac_config import IacConfigScanner
from app.scanners.database_static import DatabaseStaticScanner
from app.scanners.api_security import ApiSecurityScanner
from app.scanners.ai_security import AiSecurityScanner
from app.scanners.extended_tools import build_repo_file_index
from app.scanners.tool_catalog import (
    compute_intensity_coverage_summary,
    get_credentialed_adapters,
    get_dast_adapters,
    get_enrichers,
    get_static_adapters,
    normalize_intensity,
)
from app.services.sbom import inspect_dependency_inventory, persist_sbom_components
from app.services.normalization import normalize_and_persist_scan_results
from app.services.security_controls import evaluate_security_controls
from app.services.remediations import generate_deterministic_remediations
from app.services.dpdp_controls import evaluate_dpdp_controls


def check_session_quotas_and_dedupe(
    db: Session,
    session_id: str,
    repository_id: str,
    commit_sha: str | None = None
) -> None:
    """
    Enforce per-session concurrent limits and active audit deduplication (FR-ACC-02).
    """
    active_statuses = ["QUEUED", "IMPORTING", "SCANNING", "NORMALIZING"]

    # 1. Deduplication check
    existing_active = db.query(AuditModel).filter(
        AuditModel.session_id == session_id,
        AuditModel.repository_id == repository_id,
        AuditModel.status.in_(active_statuses)
    ).first()

    if existing_active:
        raise DuplicateActiveAuditError(
            f"An audit for this repository is already in progress (Audit ID: {existing_active.id})"
        )

    # 2. Concurrency quota check
    active_count = db.query(AuditModel).filter(
        AuditModel.session_id == session_id,
        AuditModel.status.in_(active_statuses)
    ).count()

    if active_count >= limits.MAX_ACTIVE_AUDITS_PER_SESSION:
        raise QuotaExceededError(
            f"Concurrent audit quota ({limits.MAX_ACTIVE_AUDITS_PER_SESSION}) exceeded for this session."
        )

    # 3. Hourly quota check (Playbook §16)
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    hourly_count = db.query(AuditModel).filter(
        AuditModel.session_id == session_id,
        AuditModel.created_at >= one_hour_ago
    ).count()

    if hourly_count >= limits.MAX_AUDITS_PER_HOUR_PER_SESSION:
        raise QuotaExceededError(
            f"Hourly audit submission quota ({limits.MAX_AUDITS_PER_HOUR_PER_SESSION}/hour) exceeded for this session."
        )


def log_audit_event(
    db: Session,
    audit_id: str,
    stage: str,
    state: str,
    message: str
) -> AuditEventModel:
    """Append immutable ordered event to audit_events table."""
    event = AuditEventModel(
        audit_id=audit_id,
        stage=stage,
        state=state,
        message=message,
        timestamp=datetime.utcnow()
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def _record_component(db, audit_id, component, status, *, tool=None, version="unknown", duration_ms=0, **metrics):
    db.add(ToolRunModel(
        audit_id=audit_id, tool=tool or component, version=version, exit_status=status,
        duration_ms=duration_ms, coverage_metrics={
            "assessment_plan": ASSESSMENT_PLAN, "component": component, **metrics,
        },
    ))
    db.commit()


class _AuditCancelledError(RuntimeError):
    """Raised when an audit has been cooperatively cancelled while running."""


def _worker_execution_capabilities() -> dict[str, str]:
    """Verify local sandbox capability on the worker while preserving test monkeypatches."""
    fn = execution_capabilities
    try:
        if "require_local_sandbox" in inspect.signature(fn).parameters:
            return fn(require_local_sandbox=True)
    except Exception:
        pass
    return fn()


def _is_cancel_requested(db: Session, audit_id: str) -> bool:
    """Return True if database state or Redis cancel flag indicates audit cancellation."""
    try:
        row = (
            db.query(AuditModel.current_stage, AuditModel.coverage_json)
            .filter(AuditModel.id == audit_id)
            .first()
        )
        if row is not None:
            stage, cov = row
            if stage == "CANCELLED" or bool((cov or {}).get("cancel_requested")):
                return True
    except Exception:
        pass
    try:
        from redis import Redis

        with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.3, socket_timeout=0.3) as conn:
            if conn.get(f"securescan:audit:cancel:{audit_id}"):
                return True
    except Exception:
        pass
    return False


def _cleanup_job_containers(
    audit_id: str,
    *,
    worker_id: str | None = None,
    lease_id: str | None = None,
    attempt: int | None = None,
) -> list[str]:
    """Force-remove managed containers owned by `audit_id` (optionally scoped to worker/lease/attempt)."""
    from app.sandbox.docker import DockerSandbox

    sb = DockerSandbox(default_image=settings.SANDBOX_IMAGE)
    return sb.cleanup_job_containers(
        audit_id,
        worker_id=worker_id,
        lease_id=lease_id,
        attempt=attempt,
    )


class _StaleLeaseFencedError(RuntimeError):
    """Raised when the current worker's lease expired or was superseded by another worker."""


def _assert_valid_lease_fence(db: Session, audit_id: str, lease_mgr, sched_job, lease) -> None:
    """Abort execution cleanly before persisting if cancelled or fenced by a newer lease."""
    if _is_cancel_requested(db, audit_id):
        raise _AuditCancelledError("Audit cancellation requested.")
    if lease_mgr is not None and sched_job is not None and lease is not None:
        if not lease_mgr.validate_fence(sched_job.job_id, lease.lease_id):
            raise _StaleLeaseFencedError(
                f"Lease '{lease.lease_id}' expired or was superseded for job '{sched_job.job_id}'."
            )


def execute_scan_pipeline(
    audit_id: str,
    worktree_dir: Path | None = None,
    *,
    worker_id: str | None = None,
) -> None:
    """
    Executes full M2 scan pipeline:
    QUEUED -> IMPORTING -> SCANNING -> NORMALIZING
    Applies Gitleaks, Semgrep, OSV-Scanner, and Bandit.
    """
    from app.execution.context import bind_execution_context, derive_job_execution_context
    from app.execution.leases import LeaseConflictError, LeaseManager
    from app.execution.receipts import ExecutionReceipt, TeardownLedger, sha256_tree_digest
    from app.execution.scheduler import ExecutionScheduler, JobState

    db = SessionLocal()
    claimed = False
    target_dir: Path | None = worktree_dir
    audit_org_id: str | None = None
    audit_proj_id: str | None = None
    audit_tenant_id: str = "session"
    scheduler = None
    lease_mgr = None
    sched_job = None
    lease = None
    resolved_worker_id = (worker_id or "").strip() or f"worker-{socket.gethostname()}-{os.getpid()}-{uuid4().hex[:6]}"
    ctx_stack = ExitStack()
    inputs_digest = ""
    outputs_summary: list[str] = []
    start_ts = datetime.utcnow()
    final_job_state = JobState.FAILED
    error_note: str | None = None
    fenced_out = False
    try:
        audit = db.query(AuditModel).filter(AuditModel.id == audit_id).first()
        if not audit:
            return
        audit_org_id = audit.organization_id
        audit_proj_id = audit.project_id
        audit_tenant_id = str(audit.organization_id or audit.session_id)

        denial = None
        if audit.organization_id is not None or audit.project_id is not None:
            from app.models.platform import OrganizationModel, ProjectModel

            org = db.get(OrganizationModel, audit.organization_id) if audit.organization_id else None
            proj = db.get(ProjectModel, audit.project_id) if audit.project_id else None
            repo_row = db.get(RepositoryModel, audit.repository_id)
            target_row = db.get(TargetModel, audit.target_id) if audit.target_id else None
            if (
                org is None
                or org.status != "ACTIVE"
                or proj is None
                or proj.status != "ACTIVE"
                or proj.organization_id != audit.organization_id
                or repo_row is None
                or repo_row.organization_id != audit.organization_id
                or repo_row.project_id != audit.project_id
                or (
                    target_row is not None
                    and (target_row.organization_id != audit.organization_id or target_row.project_id != audit.project_id)
                )
            ):
                denial = "Tenant or project worker ownership validation failed."
        worker_caps = _worker_execution_capabilities()
        if denial is None and worker_caps.get("static") != "AVAILABLE":
            denial = UNAVAILABLE_MESSAGE
        elif denial is None and (audit.target_id or "DAST" in (audit.scopes or [])) and worker_caps.get("dynamic") != "AVAILABLE":
            denial = "Dynamic assessment is unavailable."
        elif denial is None and audit.organization_id is None and not db.get(RepositoryAccessModel, (audit.repository_id, audit.session_id)):
            denial = "Assessment authorization is unavailable."
        if denial:
            rejected = db.query(AuditModel).filter_by(id=audit_id, status="QUEUED").update({
                "status": "FAILED", "current_stage": "FAILED", "completed_at": datetime.utcnow(),
            })
            db.commit()
            if rejected:
                log_audit_event(db, audit_id, "FAILED", "UNAVAILABLE", denial)
            return

        repo = db.query(RepositoryModel).filter(RepositoryModel.id == audit.repository_id).first()
        if not repo:
            return

        if _is_cancel_requested(db, audit_id):
            db.query(AuditModel).filter_by(id=audit_id, status="QUEUED").update({
                "status": "FAILED", "current_stage": "CANCELLED", "completed_at": datetime.utcnow(),
            })
            db.commit()
            return

        # A cancelled or duplicate queue delivery must not reach execution.
        claimed = db.query(AuditModel).filter_by(id=audit_id, status="QUEUED").update({
            "status": "IMPORTING",
            "current_stage": "IMPORTING",
        }) == 1
        db.commit()
        if not claimed:
            return

        scheduler = ExecutionScheduler(settings.EVIDENCE_STORAGE_DIR / "execution_scheduler.db", redis_url=settings.REDIS_URL)
        lease_mgr = LeaseManager(scheduler)
        sched_job = scheduler.enqueue(
            tenant_id=audit_tenant_id,
            engine_id="audit_pipeline",
            idempotency_key=f"audit:{audit_id}",
        )
        if sched_job.cancel_requested or sched_job.state == JobState.CANCELLED:
            raise _AuditCancelledError("Execution job was cancelled prior to lease acquisition.")
        try:
            lease = lease_mgr.acquire_lease(sched_job.job_id, worker_id=resolved_worker_id, ttl_seconds=600.0)
        except LeaseConflictError as lc_exc:
            raise _StaleLeaseFencedError(f"Duplicate or conflicting lease for audit '{audit_id}': {lc_exc}") from lc_exc
        scheduler.transition(sched_job.job_id, new_state=JobState.RUNNING, lease_id=lease.lease_id)
        exec_ctx = derive_job_execution_context(
            job_id=audit_id,
            worker_id=lease.worker_id,
            lease_id=lease.lease_id,
            attempt=lease.attempt,
            organization_id=audit_org_id,
            project_id=audit_proj_id,
        )
        ctx_stack.enter_context(bind_execution_context(exec_ctx))

        is_uploaded = repo.canonical_url.startswith("upload://")
        is_web_only = repo.canonical_url.startswith("web://")
        log_audit_event(
            db,
            audit_id=audit_id,
            stage="IMPORTING",
            state="IN_PROGRESS",
            message=(
                f"Preparing live website target workspace '{repo.github_repo}'"
                if is_web_only
                else f"Loading uploaded repository '{repo.github_repo}'"
                if is_uploaded
                else f"Starting safe clone of {repo.canonical_url}"
            )
        )

        target_dir = worktree_dir or audit_worktree_dir(
            audit_id,
            organization_id=audit.organization_id,
            project_id=audit.project_id,
        )

        # Check if web-only target, local fixture, uploaded archive, or clone remote
        if not target_dir.exists():
            if is_web_only:
                target_dir.mkdir(parents=True, exist_ok=True)
                resolved_sha = audit.commit_sha
            elif is_uploaded:
                staged_upload_dir = resolve_existing_upload_dir(
                    str(repo.id),
                    organization_id=repo.organization_id,
                    project_id=repo.project_id,
                )
                if staged_upload_dir is None or not staged_upload_dir.exists():
                    raise RuntimeError(
                        "Uploaded repository files are no longer available on disk. Please re-upload the repository."
                    )
                shutil.copytree(staged_upload_dir, target_dir, symlinks=False, ignore_dangling_symlinks=True)
                resolved_sha = repo.last_commit_sha or audit.commit_sha
            else:
                resolved_sha = clone_shallow_worktree(
                    canonical_url=repo.canonical_url,
                    target_dir=target_dir,
                    branch=repo.default_branch,
                    commit_sha=audit.commit_sha
                )
        else:
            resolved_sha = audit.commit_sha or repo.last_commit_sha

        if _is_cancel_requested(db, audit_id) or (lease_mgr and sched_job and lease and not lease_mgr.validate_fence(sched_job.job_id, lease.lease_id)):
            raise _AuditCancelledError("Audit cancelled during repository preparation.")
        if lease_mgr and lease:
            try:
                lease = lease_mgr.renew_lease(lease, ttl_seconds=600.0)
            except Exception:
                pass
        if not is_web_only and target_dir.exists():
            inputs_digest = sha256_tree_digest(target_dir)

        languages, frameworks = ([], []) if is_web_only else detect_languages_and_frameworks(target_dir)
        scan_intensity = normalize_intensity((audit.coverage_json or {}).get("intensity"))
        repo_file_index = [] if is_web_only else build_repo_file_index(target_dir)
        target_verified = False
        if audit.target_id:
            try:
                from app.services.targets import assert_target_can_be_scanned

                assert_target_can_be_scanned(db, audit.target_id, requires_active_testing=True)
                target_verified = True
            except Exception:
                target_verified = False
        repo.last_commit_sha = resolved_sha
        repo.detected_languages = languages
        repo.detected_frameworks = frameworks
        audit.commit_sha = resolved_sha
        audit.coverage_json = {
            **(audit.coverage_json or {}),
            "source_language_inventory": {"source_revision": resolved_sha, "languages": sorted(set(languages))},
        }
        db.commit()

        log_audit_event(
            db,
            audit_id=audit_id,
            stage="IMPORTING",
            state="DONE",
            message=f"Pinned commit SHA: {resolved_sha}" if resolved_sha else "Source revision unavailable for supplied worktree."
        )

        # 2. SCANNING Stage
        audit.status = "SCANNING"
        audit.current_stage = "SCANNING"
        db.commit()

        log_audit_event(
            db,
            audit_id=audit_id,
            stage="SCANNING",
            state="IN_PROGRESS",
            message="Dispatching sandboxed scanner engines"
        )

        adapters = [
            GitleaksAdapter(),
            TruffleHogAdapter(),
            SemgrepAdapter(),
            OsvScannerAdapter(),
            BanditAdapter(),
            CustomRulesScanner(),
            IacConfigScanner(),
            DatabaseStaticScanner(),
            ApiSecurityScanner(),
            AiSecurityScanner(),
            *get_static_adapters(scan_intensity),
        ]

        scanner_results = []

        def _run_adapter_task(adapter):
            meta = adapter.metadata()
            component = getattr(adapter, "tool_name", meta.name.value)
            applicability = None
            try:
                if is_web_only:
                    result = ScannerExecutionResult(
                        meta.name, "unknown", "NOT_APPLICABLE", 0, error_code="WEB_TARGET_ONLY",
                    )
                elif adapter.supports(languages, frameworks):
                    ctx = adapter.prepare(target_dir)
                    ctx["detected_languages"] = languages
                    ctx["detected_frameworks"] = frameworks
                    ctx["file_index"] = repo_file_index
                    ctx["intensity"] = scan_intensity
                    ctx["target_verified"] = target_verified
                    result = adapter.execute(target_dir, ctx)
                    if (
                        not isinstance(result, ScannerExecutionResult)
                        or result.status not in TERMINAL_STATES
                        or not isinstance(result.raw_findings, list)
                        or not all(isinstance(finding, RawFinding) for finding in result.raw_findings)
                    ):
                        raise ValueError("Malformed scanner result")
                else:
                    applicability = applicability_for(component, audit, languages)
                    result = ScannerExecutionResult(
                        meta.name, "unknown", "NOT_APPLICABLE" if applicability else "NOT_VERIFIED",
                        0, error_code="UNSUPPORTED_PROJECT",
                    )
            except (TimeoutError, TimeoutExpired):
                result = ScannerExecutionResult(meta.name, "unknown", "TIMEOUT", 0, error_code="TOOL_TIMEOUT")
            except Exception as exc:
                from app.sandbox.base import ScannerNetworkPolicyError

                if isinstance(exc, ScannerNetworkPolicyError):
                    result = ScannerExecutionResult(
                        meta.name,
                        "unknown",
                        "NOT_VERIFIED",
                        0,
                        error_code="NETWORK_POLICY_BLOCKED",
                        error_message=redact_text(str(exc)),
                    )
                elif isinstance(exc, SandboxUnavailableError):
                    result = ScannerExecutionResult(meta.name, "unknown", "UNAVAILABLE", 0, error_code="SANDBOX_UNAVAILABLE")
                else:
                    result = ScannerExecutionResult(
                        meta.name, "unknown", "FAILED", 0, error_code=type(exc).__name__
                    )
            return meta, component, applicability, result

        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [
                executor.submit(contextvars.copy_context().run, _run_adapter_task, adapter)
                for adapter in adapters
            ]
            for fut in as_completed(futures):
                meta, component, applicability, result = fut.result()
                actual_tool = result.source_tool or getattr(result.scanner, "value", result.scanner)
                fallback = result.fallback or (actual_tool == "custom" and meta.name.value != "custom")
                if actual_tool == "custom":
                    actual_tool = f"{component}_builtin_fallback" if fallback else component
                result.source_tool = actual_tool
                result.fallback = fallback
                # A built-in substitute can emit observations but cannot establish external coverage.
                if fallback and result.status == "COMPLETED":
                    result.status = "NOT_VERIFIED"
                result.execution_ref = str(uuid4())
                scanner_results.append(result)
                _record_component(
                    db, audit_id, component, result.status, tool=actual_tool, version=result.version,
                    duration_ms=result.duration_ms,
                    findings_count=len(result.raw_findings),
                    fallback=fallback, external_status=result.external_status,
                    exit_code=result.exit_code, error_code=result.error_code,
                    applicability=applicability, execution_ref=result.execution_ref,
                )
                outputs_summary.append(f"{actual_tool}:{result.status}:{len(result.raw_findings)}")
                log_audit_event(
                    db, audit_id, "SCANNING", result.status, f"{actual_tool}: {result.status}"
                )
                if _is_cancel_requested(db, audit_id):
                    for rem in futures:
                        rem.cancel()
                    raise _AuditCancelledError("Audit cancelled during scanner execution.")

        _assert_valid_lease_fence(db, audit_id, lease_mgr, sched_job, lease)
        if lease_mgr and lease:
            try:
                lease = lease_mgr.renew_lease(lease, ttl_seconds=600.0)
            except Exception:
                pass

        # 3. NORMALIZING Stage
        log_audit_event(
            db,
            audit_id=audit_id,
            stage="NORMALIZING",
            state="IN_PROGRESS",
            message="Normalizing findings and verifying redaction"
        )

        total_findings, _ = normalize_and_persist_scan_results(
            db=db,
            audit_id=audit_id,
            scanner_results=scanner_results
        )

        # Record explicit intensity coverage & omitted higher-tier tools (WP-02A MAJOR-01)
        executed_tool_ids = [
            str(r.source_tool or getattr(r.scanner, "value", r.scanner))
            for r in scanner_results
        ]
        audit.coverage_json = {
            **(audit.coverage_json or {}),
            "intensity_coverage": compute_intensity_coverage_summary(scan_intensity, executed_tool_ids),
        }
        db.commit()

        # WP-04/WP-04A Engineering Assurance stages (Discovery -> E02 -> E03 -> E04 -> E05)
        # Uses resolved target_dir (supports worktree_dir=None API/RQ git-clone & ZIP-upload audits),
        # propagates authoritative ExecutionContext, enforces lease fencing before persistence,
        # and records explicit engineering failures without aborting independent security findings.
        if not is_web_only and target_dir and Path(target_dir).is_dir():
            worker_logger = logging.getLogger("securescan.worker")
            try:
                from app.engineering.orchestrator import (
                    persist_engineering_evidence_and_atlas,
                    run_engineering_pipeline,
                )
                from app.execution.context import get_current_execution_context

                exec_ctx = get_current_execution_context()
                eng_summary = run_engineering_pipeline(
                    Path(target_dir),
                    assessment_id=audit_id,
                    organization_id=audit.organization_id,
                    project_id=audit.project_id,
                    source_revision=audit.commit_sha or "HEAD",
                    intensity=scan_intensity,
                    execution_context=exec_ctx,
                )
                # Authoritative lease fence MUST pass before persisting any engineering findings or Atlas rows.
                _assert_valid_lease_fence(db, audit_id, lease_mgr, sched_job, lease)
                persist_engineering_evidence_and_atlas(
                    db,
                    assessment_id=audit_id,
                    organization_id=audit.organization_id,
                    project_id=audit.project_id,
                    summary=eng_summary,
                    lease_valid=True,
                )
                audit.coverage_json = {
                    **(audit.coverage_json or {}),
                    "engineering": eng_summary.model_dump(),
                }
                db.commit()
            except (_StaleLeaseFencedError, _AuditCancelledError):
                raise
            except Exception as eng_exc:
                db.rollback()
                err_msg = redact_text(f"{type(eng_exc).__name__}: {eng_exc}")[:300]
                worker_logger.warning("[Audit %s] WP-04 engineering pipeline error: %s", audit_id, err_msg)
                audit.coverage_json = {
                    **(audit.coverage_json or {}),
                    "engineering": {
                        "assessment_id": audit_id,
                        "status": "ERROR",
                        "error": err_msg,
                        "security_pass_implied": False,
                        "limitations": [f"Engineering assurance stage failed cleanly without aborting security scan: {err_msg}"],
                    },
                }
                db.add(
                    ScannerRunModel(
                        id=str(uuid4()),
                        audit_id=audit_id,
                        scanner="engineering_pipeline",
                        version="4.1.0",
                        status="FAILED",
                        duration_ms=0,
                        findings_count=0,
                        error_code=type(eng_exc).__name__,
                        provenance={"engine_id": "E02-E05", "error": err_msg, "security_pass_implied": False},
                    )
                )
                db.commit()

        log_audit_event(
            db,
            audit_id=audit_id,
            stage="NORMALIZING",
            state="DONE",
            message=f"Normalization complete. Total verified findings: {total_findings}"
        )

        # 3b. SBOM Extraction & Persistence (Step 4, ADR-002)
        if is_web_only:
            _record_component(db, audit_id, "sbom", "NOT_APPLICABLE", scope="web-target-only")
        else:
            try:
                inventory = inspect_dependency_inventory(target_dir)
                persisted_count = persist_sbom_components(db, audit_id, inventory.components)
                if persisted_count > 0:
                    log_audit_event(
                        db,
                        audit_id=audit_id,
                        stage="NORMALIZING",
                        state="DONE",
                        message=f"SBOM generated: cataloged {persisted_count} components across lockfiles."
                    )
                _record_component(
                    db, audit_id, "sbom", inventory.status, inputs=inventory.inputs,
                    components_count=persisted_count, scope="root-dependency-inventory",
                    inventory_outcome="COMPLETE" if inventory.status == "COMPLETED" else
                    "PARTIAL" if persisted_count else "UNAVAILABLE",
                )
            except Exception:
                db.rollback()
                _record_component(db, audit_id, "sbom", "FAILED")

        # 3b. OPTIONAL DYNAMIC (DAST) & RUNTIME DATABASE SCANNERS (capability-gated)
        target_url = None
        dast_crawled_pages = []
        dast_summary: dict = {"executed": False, "target_url": None}
        if audit.target_id and worker_caps.get("dynamic") == "AVAILABLE":
            from app.dast.pipeline import DastPipeline
            target_obj = db.get(TargetModel, audit.target_id)
            target_url = getattr(target_obj, "url", None) or getattr(target_obj, "primary_url", None) if target_obj else None
            if target_url:
                log_audit_event(
                    db, audit_id, "DAST", "IN_PROGRESS",
                    f"Running live website DAST, HTTP probe, and Nuclei scans on {target_url}",
                )
                try:
                    dast_res = DastPipeline.run_scan(
                        target_url=target_url,
                        target_id=audit.target_id,
                        db=db,
                        passive_only=not bool(getattr(target_obj, "verified", False)),
                        progress_cb=lambda phase, _pct, msg: log_audit_event(
                            db, audit_id, f"DAST:{phase}", "IN_PROGRESS", msg
                        ),
                    )
                    dast_crawled_pages = getattr(dast_res, "crawled_pages", None) or []
                    for df in dast_res.findings:
                        db.add(FindingModel(
                            id=str(uuid4()),
                            audit_id=audit_id,
                            fingerprint=str(df.get("fingerprint") or uuid4().hex[:16]),
                            scanner_name="dast_zap",
                            scanner_version="2.15.0",
                            rule_id=str(df.get("rule_id") or "dast-finding"),
                            category=str(df.get("category") or "dast"),
                            severity=str(df.get("severity") or "MEDIUM"),
                            confidence=str(df.get("confidence") or "POTENTIAL"),
                            title=str(df.get("title") or "DAST Finding")[:255],
                            description=str(df.get("description") or ""),
                            file_path=str(df.get("url") or target_url)[:1024],
                            start_line=1,
                            end_line=1,
                            technical_fix=str(df.get("remediation") or "Apply runtime HTTP/TLS hardening."),
                        ))
                    db.add(ScannerRunModel(
                        id=str(uuid4()),
                        audit_id=audit_id,
                        scanner="dast_zap",
                        version="2.15.0",
                        status="COMPLETED",
                        duration_ms=int(dast_res.duration_seconds * 1000),
                        findings_count=len(dast_res.findings),
                        provenance={
                            "engine": "dast_zap",
                            "fallback": False,
                            "external_status": "COMPLETED",
                            "exit_code": 0,
                            "validation": "RECORDED_EXECUTION",
                        },
                    ))
                    db.commit()
                    _record_component(db, audit_id, "dynamic", "COMPLETED", target_url=target_url)

                    # Complementary live-web scanners run concurrently up to the requested intensity tier
                    from app.scanners.httpx_probe import HttpxProbeAdapter
                    from app.scanners.nuclei import NucleiAdapter
                    dast_adapters = [HttpxProbeAdapter(), NucleiAdapter(), *get_dast_adapters(scan_intensity)]
                    sub_counts: dict[str, int] = {}

                    def _run_dast_tool(inst):
                        t_name = getattr(inst, "tool_name", None) or (
                            "httpx_probe" if isinstance(inst, HttpxProbeAdapter) else "nuclei"
                        )
                        try:
                            r = inst.execute(
                                target_dir,
                                {
                                    "target_url": target_url,
                                    "target_verified": target_verified,
                                    "file_index": repo_file_index,
                                    "intensity": scan_intensity,
                                },
                            )
                        except Exception as d_exc:
                            r = ScannerExecutionResult(
                                inst.metadata().name,
                                getattr(inst, "VERSION", "unknown"),
                                "FAILED",
                                0,
                                error_code=type(d_exc).__name__,
                                error_message=str(d_exc)[:200],
                                source_tool=t_name,
                                fallback=False,
                            )
                        return t_name, r

                    with ThreadPoolExecutor(max_workers=4) as dast_pool:
                        for dast_name, res in dast_pool.map(
                            lambda inst: contextvars.copy_context().run(_run_dast_tool, inst),
                            dast_adapters,
                        ):
                            sub_counts[dast_name] = len(res.raw_findings)
                            for rf in res.raw_findings:
                                db.add(FindingModel(
                                    id=str(uuid4()),
                                    audit_id=audit_id,
                                    fingerprint=str(getattr(rf, "fingerprint", None) or uuid4().hex[:16]),
                                    scanner_name=dast_name,
                                    scanner_version=res.version,
                                    rule_id=rf.rule_id,
                                    category=rf.category,
                                    severity=rf.severity.value if hasattr(rf.severity, "value") else str(rf.severity),
                                    confidence=rf.confidence.value if hasattr(rf.confidence, "value") else str(rf.confidence),
                                    title=rf.title[:255],
                                    description=rf.description,
                                    file_path=rf.file_path[:1024],
                                    start_line=rf.start_line,
                                    end_line=rf.end_line,
                                    redacted_snippet=rf.raw_snippet,
                                    technical_fix=rf.technical_fix,
                                ))
                            db.add(ScannerRunModel(
                                id=str(uuid4()),
                                audit_id=audit_id,
                                scanner=dast_name,
                                version=res.version,
                                status=res.status,
                                duration_ms=res.duration_ms,
                                findings_count=len(res.raw_findings),
                                error_code=res.error_code,
                                provenance={
                                    "engine": dast_name,
                                    "fallback": res.fallback,
                                    "external_status": res.external_status,
                                    "exit_code": res.exit_code,
                                    "validation": "RECORDED_EXECUTION" if res.status == "COMPLETED" else "NOT_VERIFIED",
                                },
                            ))
                            db.commit()
                            log_audit_event(db, audit_id, "DAST", res.status, f"{dast_name}: {res.status} ({len(res.raw_findings)} findings)")
                    dast_summary = {
                        "executed": True,
                        "target_url": target_url,
                        "crawled_urls_count": len(dast_res.crawled_urls),
                        "dast_findings": len(dast_res.findings),
                        **sub_counts,
                    }
                except Exception as exc:
                    db.rollback()
                    db.add(ScannerRunModel(
                        id=str(uuid4()),
                        audit_id=audit_id,
                        scanner="dast_zap",
                        version="2.15.0",
                        status="FAILED",
                        duration_ms=0,
                        findings_count=0,
                        error_code=type(exc).__name__,
                    ))
                    db.commit()
                    _record_component(db, audit_id, "dynamic", "FAILED", target_url=target_url)
                    log_audit_event(db, audit_id, "DAST", "FAILED", f"Live DAST failed ({type(exc).__name__}).")

        if audit.target_id and worker_caps.get("runtime_database") == "AVAILABLE":
            from app.scanners.database_runtime import DatabaseRuntimeScanner
            try:
                rt_res = DatabaseRuntimeScanner(db).execute_runtime_scan(audit.target_id)
                rt_findings = rt_res.get("findings") or []
                for rf in rt_findings:
                    db.add(FindingModel(
                        id=str(uuid4()),
                        audit_id=audit_id,
                        fingerprint=str(getattr(rf, "fingerprint", None) or uuid4().hex[:16]),
                        scanner_name="database_runtime",
                        scanner_version=DatabaseRuntimeScanner.VERSION,
                        rule_id=str(getattr(rf, "rule_id", "db-runtime")),
                        category=str(getattr(rf, "category", "database")),
                        severity=str(getattr(getattr(rf, "severity", None), "value", getattr(rf, "severity", "HIGH"))),
                        confidence=str(getattr(getattr(rf, "confidence", None), "value", getattr(rf, "confidence", "CONFIRMED"))),
                        title=str(getattr(rf, "title", "Runtime Database Finding"))[:255],
                        description=str(getattr(rf, "description", "")),
                        file_path=str(getattr(rf, "file_path", "runtime:database"))[:1024],
                        start_line=1,
                        end_line=1,
                    ))
                db.add(ScannerRunModel(
                    id=str(uuid4()),
                    audit_id=audit_id,
                    scanner="database_runtime",
                    version=DatabaseRuntimeScanner.VERSION,
                    status="COMPLETED",
                    duration_ms=0,
                    findings_count=len(rt_findings),
                ))
            except Exception as exc:
                db.add(ScannerRunModel(
                    id=str(uuid4()),
                    audit_id=audit_id,
                    scanner="database_runtime",
                    version=DatabaseRuntimeScanner.VERSION,
                    status="FAILED",
                    duration_ms=0,
                    findings_count=0,
                    error_code=type(exc).__name__,
                ))

        # 3c. CREDENTIALED INTEGRATIONS & POST-SCAN ENRICHMENT (tier-gated)
        credentialed_adapters = get_credentialed_adapters(scan_intensity)
        if credentialed_adapters:
            cred_ctx = {
                "target_url": target_url,
                "target_verified": target_verified,
                "file_index": repo_file_index,
                "intensity": scan_intensity,
                "repo": repo,
            }
            for cred in credentialed_adapters:
                c_name = getattr(cred, "tool_name", "credentialed")
                try:
                    c_res = cred.execute(target_dir, dict(cred_ctx))
                except Exception as c_exc:
                    c_res = ScannerExecutionResult(
                        ScannerName.CUSTOM,
                        getattr(cred, "VERSION", "unknown"),
                        "FAILED",
                        0,
                        error_code=type(c_exc).__name__,
                        source_tool=c_name,
                    )
                for rf in c_res.raw_findings:
                    db.add(FindingModel(
                        id=str(uuid4()),
                        audit_id=audit_id,
                        fingerprint=str(getattr(rf, "fingerprint", None) or uuid4().hex[:16]),
                        scanner_name=c_name,
                        scanner_version=c_res.version,
                        rule_id=rf.rule_id,
                        category=rf.category,
                        severity=rf.severity.value if hasattr(rf.severity, "value") else str(rf.severity),
                        confidence=rf.confidence.value if hasattr(rf.confidence, "value") else str(rf.confidence),
                        title=rf.title[:255],
                        description=rf.description,
                        file_path=rf.file_path[:1024],
                        start_line=rf.start_line,
                        end_line=rf.end_line,
                        redacted_snippet=rf.raw_snippet,
                        technical_fix=rf.technical_fix,
                    ))
                db.add(ScannerRunModel(
                    id=str(uuid4()),
                    audit_id=audit_id,
                    scanner=c_name,
                    version=c_res.version,
                    status=c_res.status,
                    duration_ms=c_res.duration_ms,
                    findings_count=len(c_res.raw_findings),
                    error_code=c_res.error_code,
                    provenance={
                        "engine": c_name,
                        "fallback": c_res.fallback,
                        "validation": "RECORDED_EXECUTION" if c_res.status == "COMPLETED" else "NOT_VERIFIED",
                    },
                ))
            db.commit()

        enrichers = get_enrichers(scan_intensity)
        if enrichers:
            for enr in enrichers:
                e_name = getattr(enr, "tool_name", "enrichment")
                try:
                    e_res = enr.enrich(db=db, audit_id=audit_id, target_dir=target_dir, context={"intensity": scan_intensity})
                    e_status = str((e_res or {}).get("status") or "COMPLETED")
                    e_count = int((e_res or {}).get("updated_count") or 0)
                    db.add(ScannerRunModel(
                        id=str(uuid4()),
                        audit_id=audit_id,
                        scanner=e_name,
                        version=getattr(enr, "VERSION", "1.0.0"),
                        status=e_status,
                        duration_ms=int((e_res or {}).get("duration_ms") or 0),
                        findings_count=e_count,
                        error_code=(e_res or {}).get("error_code"),
                        provenance={"engine": e_name, "mode": "enrichment"},
                    ))
                    db.commit()
                except Exception as e_exc:
                    db.rollback()
                    db.add(ScannerRunModel(
                        id=str(uuid4()),
                        audit_id=audit_id,
                        scanner=e_name,
                        version=getattr(enr, "VERSION", "1.0.0"),
                        status="FAILED",
                        duration_ms=0,
                        findings_count=0,
                        error_code=type(e_exc).__name__,
                    ))
                    db.commit()

        # 4. CONTROLS EVALUATION & REMEDIATION Stage (M3)
        log_audit_event(
            db,
            audit_id=audit_id,
            stage="CONTROLS",
            state="IN_PROGRESS",
            message="Evaluating 32 security controls and generating remediations"
        )

        security_controls = evaluate_security_controls(
            db=db,
            audit_id=audit_id,
            detected_languages=languages,
            detected_frameworks=frameworks
        )

        _record_component(db, audit_id, "security_controls", "COMPLETED", control_refs=[row.id for row in security_controls])

        generate_deterministic_remediations(
            db=db,
            audit_id=audit_id
        )

        scope_set = {str(s).upper() for s in (audit.scopes or [])}
        dpdp_summary: dict = {"evaluated": False}
        if "DPDP" in scope_set or "BOTH" in scope_set:
            as_of_val = None
            if getattr(settings, "AS_OF_DATE", None):
                try:
                    as_of_val = datetime.strptime(str(settings.AS_OF_DATE)[:10], "%Y-%m-%d").date()
                except (ValueError, TypeError) as exc:
                    logging.getLogger("securescan.worker").warning("Invalid AS_OF_DATE %r: %s", settings.AS_OF_DATE, exc)
            live_dpdp_signals = None
            if target_url:
                try:
                    live_dpdp_signals = LiveSiteDpdpAuditor.audit(target_url, crawled_pages=dast_crawled_pages)
                    log_audit_event(
                        db,
                        audit_id=audit_id,
                        stage="DPDP",
                        state="DONE",
                        message=(
                            f"Live website DPDP audit complete ({live_dpdp_signals.get('pages_inspected', 0)} pages, "
                            f"privacy_notice={live_dpdp_signals.get('privacy_notice_found')}, "
                            f"trackers={len(live_dpdp_signals.get('third_party_trackers') or [])})"
                        ),
                    )
                except Exception as exc:
                    logging.getLogger("securescan.worker").warning("Live site DPDP inspection failed: %s", exc)
            dpdp_controls = evaluate_dpdp_controls(
                db=db,
                audit_id=audit_id,
                as_of_date=as_of_val or date.today(),
                target_dir=None if is_web_only else target_dir,
                live_dpdp_signals=live_dpdp_signals,
            )
            dpdp_summary = {
                "evaluated": True,
                "controls_count": len(dpdp_controls),
                "evidence_supports": sum(1 for c in dpdp_controls if c.readiness_label == "evidence_supports"),
                "potential_gap": sum(1 for c in dpdp_controls if c.readiness_label == "potential_gap"),
                "live_dpdp": live_dpdp_signals or {},
            }

            _record_component(db, audit_id, "dpdp_controls", "COMPLETED", control_refs=[row.id for row in dpdp_controls])

        coverage = assess_coverage(db, audit)
        try:
            from app.workers.platform_synthesis import materialize_platform_3_0_artifacts

            log_audit_event(
                db,
                audit_id=audit_id,
                stage="SWARM",
                state="IN_PROGRESS",
                message="Running multi-agent security, DAST, DPDP, risk, and remediation Swarm team",
            )
            def _synthesis_lease_check() -> bool:
                try:
                    _assert_valid_lease_fence(db, audit_id, lease_mgr, sched_job, lease)
                    return True
                except PermissionError:
                    return False

            from app.execution.context import get_current_execution_context
            swarm_counts = materialize_platform_3_0_artifacts(
                db,
                audit=audit,
                repo=repo,
                target_dir=None if is_web_only else target_dir,
                coverage=coverage,
                target_url=target_url,
                dast_summary=dast_summary,
                dpdp_summary=dpdp_summary,
                lease_check=_synthesis_lease_check,
                execution_context=get_current_execution_context(),
            )
            log_audit_event(
                db,
                audit_id=audit_id,
                stage="SWARM",
                state="DONE",
                message=f"Swarm agents completed ({swarm_counts.get('swarm_tasks', 0)} tasks, {swarm_counts.get('remediation_proposals', 0)} remediation proposals).",
            )
        except Exception as exc:
            logging.getLogger("securescan.worker").warning("Platform synthesis failed: %s", exc)
            db.rollback()
        _assert_valid_lease_fence(db, audit_id, lease_mgr, sched_job, lease)

        audit.status = "COMPLETED" if coverage["complete"] else "PARTIAL"
        audit.current_stage = "COMPLETED"
        audit.completed_at = datetime.utcnow()
        audit.coverage_json = {**(audit.coverage_json or {}), "evidence_revision": EVIDENCE_REVISION, "mandatory_coverage": coverage}
        db.commit()
        final_job_state = JobState.COMPLETED
        if scheduler and sched_job and lease:
            try:
                scheduler.transition(sched_job.job_id, new_state=JobState.COMPLETED, lease_id=lease.lease_id)
            except PermissionError:
                pass

        log_audit_event(
            db,
            audit_id=audit_id,
            stage="CONTROLS",
            state="DONE",
            message="Assessment finished." if coverage["complete"] else "Assessment finished with incomplete mandatory coverage."
        )

    except _StaleLeaseFencedError as exc:
        db.rollback()
        fenced_out = True
        final_job_state = JobState.TIMED_OUT
        error_note = redact_text(str(exc))[:500]
        logging.getLogger("securescan.worker").warning("Execution fenced for audit %s: %s", audit_id, error_note)

    except _AuditCancelledError as exc:
        db.rollback()
        if not claimed:
            raise
        final_job_state = JobState.CANCELLED
        error_note = redact_text(str(exc))[:500]
        if scheduler and sched_job and lease:
            try:
                scheduler.transition(sched_job.job_id, new_state=JobState.CANCELLED, lease_id=lease.lease_id, error_message=error_note)
            except Exception:
                pass
        audit.status = "FAILED"
        audit.current_stage = "CANCELLED"
        audit.completed_at = datetime.utcnow()
        audit.coverage_json = {**(audit.coverage_json or {}), "mandatory_coverage": assess_coverage(db, audit)}
        db.commit()
        log_audit_event(
            db,
            audit_id=audit_id,
            stage="CANCELLED",
            state="FAILED",
            message="Assessment cancelled cleanly; partial execution aborted.",
        )

    except Exception as exc:
        db.rollback()
        if not claimed:
            raise
        final_job_state = JobState.FAILED
        error_note = redact_text(f"{type(exc).__name__}: {exc}")[:500]
        if scheduler and sched_job and lease:
            try:
                scheduler.transition(sched_job.job_id, new_state=JobState.FAILED, lease_id=lease.lease_id, error_message=error_note)
            except Exception:
                pass
        audit.status = "FAILED"
        audit.current_stage = "FAILED"
        audit.completed_at = datetime.utcnow()
        audit.coverage_json = {**(audit.coverage_json or {}), "mandatory_coverage": assess_coverage(db, audit)}
        db.commit()
        log_audit_event(
            db,
            audit_id=audit_id,
            stage="SCANNING",
            state="FAILED",
            message=f"Pipeline failed ({type(exc).__name__})."
        )
    finally:
        ctx_stack.close()
        if claimed:
            if lease is not None:
                _cleanup_job_containers(
                    audit_id,
                    worker_id=lease.worker_id,
                    lease_id=lease.lease_id,
                    attempt=lease.attempt,
                )
            if not worktree_dir and target_dir is not None and not fenced_out and lease is not None:
                purge_worktree(target_dir)
            try:
                ev_dir = evidence_audit_dir(audit_id, organization_id=audit_org_id, project_id=audit_proj_id)
                ev_dir.mkdir(parents=True, exist_ok=True)
                receipt = ExecutionReceipt(
                    job_id=sched_job.job_id if sched_job else audit_id,
                    tenant_id=audit_tenant_id,
                    engine_id="audit_pipeline",
                    tool_version=EVIDENCE_REVISION,
                    inputs_digest=inputs_digest,
                    outputs_digest=hashlib.sha256("\n".join(sorted(outputs_summary)).encode("utf-8")).hexdigest(),
                    exit_code=0 if final_job_state == JobState.COMPLETED else 1,
                    duration_ms=int((datetime.utcnow() - start_ts).total_seconds() * 1000),
                    sandbox_backend=active_isolation_backend() or "unavailable",
                    created_at=datetime.utcnow().isoformat() + "Z",
                )
                receipt_path = ev_dir / (
                    f"execution_receipt_fenced_{lease.lease_id[:8]}.json" if (fenced_out and lease) else "execution_receipt.json"
                )
                receipt_path.write_text(
                    json.dumps(
                        {
                            "job_id": receipt.job_id,
                            "audit_id": audit_id,
                            "tenant_id": receipt.tenant_id,
                            "worker_id": lease.worker_id if lease else resolved_worker_id,
                            "lease_id": lease.lease_id if lease else None,
                            "attempt": lease.attempt if lease else 1,
                            "fenced": fenced_out,
                            "engine_id": receipt.engine_id,
                            "tool_version": receipt.tool_version,
                            "inputs_digest": receipt.inputs_digest,
                            "outputs_digest": receipt.outputs_digest,
                            "exit_code": receipt.exit_code,
                            "duration_ms": receipt.duration_ms,
                            "sandbox_backend": receipt.sandbox_backend,
                            "state": final_job_state.value,
                            "error": error_note,
                            "created_at": receipt.created_at,
                        },
                        indent=2,
                        sort_keys=True,
                    ),
                    encoding="utf-8",
                )
                if target_dir is not None and not fenced_out:
                    TeardownLedger(ev_dir / "teardown_ledger.jsonl").append(
                        job_id=receipt.job_id,
                        tenant_id=audit_tenant_id,
                        staging_dir=target_dir,
                        container_name=f"job-{audit_id[:12]}",
                        cleanup_verified=bool(worktree_dir) or not target_dir.exists(),
                    )
            except Exception:
                pass
        db.close()


def recover_abandoned_assessments(
    db: Session,
    *,
    scheduler=None,
    lease_manager=None,
    sandbox=None,
    stale_after_seconds: int = 900,
    max_retries: int = 2,
) -> dict[str, list[str]]:
    """
    Reconcile abandoned IMPORTING / SCANNING / NORMALIZING audits after worker crash or lease expiry.
    - Never restarts cancelled audits.
    - Never interrupts audits with a valid unexpired lease on an active worker.
    - Re-queues bounded retries (`<= max_retries`), transitions exhausted jobs to FAILED, and writes receipts.
    """
    from app.execution.leases import LeaseManager
    from app.execution.scheduler import ExecutionScheduler, JobState
    from app.sandbox.docker import DockerSandbox

    sched = scheduler or ExecutionScheduler(settings.EVIDENCE_STORAGE_DIR / "execution_scheduler.db", redis_url=settings.REDIS_URL)
    leases = lease_manager or LeaseManager(sched)
    sb = sandbox or DockerSandbox(default_image=settings.SANDBOX_IMAGE)

    reaped_items = leases.reap_stale_leases_detailed()
    active_leases = leases.active_lease_map()
    reaped_by_audit: dict[str, dict] = {}
    for item in reaped_items:
        ikey = str(item.get("idempotency_key") or "")
        if ":audit:" in ikey:
            aid = ikey.split(":audit:", 1)[1].strip()
            if aid:
                reaped_by_audit[aid] = item

    summary: dict[str, list[str]] = {"requeued": [], "failed": [], "cancelled": []}
    now = datetime.utcnow()
    stale_cutoff = now - timedelta(seconds=max(1, int(stale_after_seconds)))

    in_flight = (
        db.query(AuditModel)
        .filter(AuditModel.status.in_(["IMPORTING", "SCANNING", "NORMALIZING"]))
        .all()
    )
    for audit in in_flight:
        audit_id = audit.id
        if audit_id in active_leases:
            # Valid unexpired worker lease exists; do not disturb peer worker execution.
            continue

        tenant_key = str(audit.organization_id or audit.session_id)
        scoped_ikey = f"{tenant_key}:audit:{audit_id}"
        with sched._conn() as conn:
            job_row = conn.execute(
                "SELECT * FROM execution_jobs WHERE idempotency_key = ?",
                (scoped_ikey,),
            ).fetchone()

        reaped_info = reaped_by_audit.get(audit_id)
        cancel_requested = (
            audit.current_stage == "CANCELLED"
            or bool((audit.coverage_json or {}).get("cancel_requested"))
            or (job_row is not None and bool(job_row["cancel_requested"]))
        )

        # If neither reaped nor past staleness threshold nor cancelled, keep untouched.
        audit_ts = getattr(audit, "started_at", None) or audit.created_at
        is_stale_unleased = audit_ts is not None and audit_ts <= stale_cutoff
        if not reaped_info and not cancel_requested and not is_stale_unleased and job_row is None:
            continue
        if job_row is not None and job_row["state"] in (JobState.LEASED.value, JobState.RUNNING.value) and not cancel_requested and not reaped_info:
            continue

        if reaped_info:
            sb.cleanup_job_containers(
                audit_id,
                worker_id=reaped_info.get("previous_worker_id"),
                lease_id=reaped_info.get("previous_lease_id"),
            )
        else:
            sb.cleanup_job_containers(audit_id)

        if cancel_requested:
            audit.status = "FAILED"
            audit.current_stage = "CANCELLED"
            audit.completed_at = now
            db.commit()
            if job_row is not None:
                sched.transition(job_row["job_id"], new_state=JobState.CANCELLED, error_message="cancelled_during_recovery")
            log_audit_event(db, audit_id, "CANCELLED", "FAILED", "Recovered abandoned cancelled assessment cleanly.")
            summary["cancelled"].append(audit_id)
            continue

        cov = dict(audit.coverage_json or {})
        recovery_attempts = int(cov.get("recovery_attempts") or 0)
        scheduler_can_retry = job_row is not None and job_row["state"] == JobState.QUEUED.value
        scheduler_exhausted = job_row is not None and job_row["state"] in (JobState.TIMED_OUT.value, JobState.FAILED.value)

        if scheduler_can_retry or (job_row is None and recovery_attempts < max_retries and not scheduler_exhausted):
            cov["recovery_attempts"] = recovery_attempts + 1
            cov["last_recovered_at"] = now.isoformat() + "Z"
            audit.status = "QUEUED"
            audit.current_stage = "QUEUED"
            audit.coverage_json = cov
            db.commit()
            log_audit_event(
                db,
                audit_id,
                "QUEUED",
                "RECOVERED",
                f"Abandoned in-flight assessment re-queued for retry (recovery_attempt={cov['recovery_attempts']}).",
            )
            summary["requeued"].append(audit_id)
        else:
            cov["recovery_failed_reason"] = "lease_retries_exhausted"
            audit.status = "FAILED"
            audit.current_stage = "FAILED"
            audit.completed_at = now
            audit.coverage_json = cov
            db.commit()
            if job_row is not None:
                sched.transition(job_row["job_id"], new_state=JobState.FAILED, error_message="recovery_retries_exhausted")
            try:
                ev_dir = evidence_audit_dir(audit_id, organization_id=audit.organization_id, project_id=audit.project_id)
                ev_dir.mkdir(parents=True, exist_ok=True)
                (ev_dir / "execution_receipt.json").write_text(
                    json.dumps(
                        {
                            "job_id": job_row["job_id"] if job_row else audit_id,
                            "audit_id": audit_id,
                            "tenant_id": tenant_key,
                            "engine_id": "audit_pipeline",
                            "state": JobState.FAILED.value,
                            "error": "recovery_retries_exhausted",
                            "recovery": True,
                            "created_at": now.isoformat() + "Z",
                        },
                        indent=2,
                        sort_keys=True,
                    ),
                    encoding="utf-8",
                )
            except Exception:
                pass
            log_audit_event(
                db,
                audit_id,
                "FAILED",
                "FAILED",
                "Abandoned in-flight assessment terminated cleanly after exhausting recovery retries.",
            )
            summary["failed"].append(audit_id)

    return summary


def execute_import_pipeline(audit_id: str) -> None:
    """Wrapper backwards-compatible with M1."""
    execute_scan_pipeline(audit_id)


def start_rq_worker() -> None:
    """Entrypoint to consume audit jobs from Redis queue using RQ (Step 2, ADR-002)."""
    import logging
    worker_logger = logging.getLogger("securescan.worker")
    try:
        import redis
        from rq import Queue, Worker
        conn = redis.from_url(settings.REDIS_URL, socket_connect_timeout=3)
        conn.ping()
        queue = Queue(settings.RQ_QUEUE_NAME, connection=conn)
        worker_logger.info("SecureScan RQ worker listening on queue '%s'...", settings.RQ_QUEUE_NAME)
        Worker([queue], connection=conn).work()
    except Exception as exc:
        worker_logger.error("RQ worker startup failed: %s", exc)
        raise


if __name__ == "__main__":
    start_rq_worker()

