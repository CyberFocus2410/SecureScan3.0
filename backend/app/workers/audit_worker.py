"""Background audit worker and pipeline state machine orchestrator."""
import os
from uuid import uuid4
import shutil
from subprocess import TimeoutExpired
from datetime import datetime, date, timedelta
from pathlib import Path
from sqlalchemy.orm import Session

from app.core.assessment_execution import execution_capabilities, UNAVAILABLE_MESSAGE
from app.core.config import settings
from app.core.limits import limits
from app.core.db import SessionLocal
from app.core.errors import (
    QuotaExceededError,
    DuplicateActiveAuditError,
    AuditNotFoundError
)
from app.models.models import (
    AuditModel,
    EVIDENCE_REVISION,
    RepositoryModel,
    RepositoryAccessModel,
    AuditEventModel,
    ToolRunModel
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


def execute_scan_pipeline(audit_id: str, worktree_dir: Path | None = None) -> None:
    """
    Executes full M2 scan pipeline:
    QUEUED -> IMPORTING -> SCANNING -> NORMALIZING
    Applies Gitleaks, Semgrep, OSV-Scanner, and Bandit.
    """
    db = SessionLocal()
    claimed = False
    try:
        audit = db.query(AuditModel).filter(AuditModel.id == audit_id).first()
        if not audit:
            return

        denial = None
        if audit.organization_id is not None or audit.project_id is not None:
            from app.models.platform import OrganizationModel, ProjectModel
            from app.models.models import TargetModel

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
        if denial is None and execution_capabilities()["static"] != "AVAILABLE":
            denial = UNAVAILABLE_MESSAGE
        elif denial is None and (audit.target_id or "DAST" in (audit.scopes or [])) and execution_capabilities()["dynamic"] != "AVAILABLE":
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

        # A cancelled or duplicate queue delivery must not reach execution.
        claimed = db.query(AuditModel).filter_by(id=audit_id, status="QUEUED").update({
            "status": "IMPORTING",
            "current_stage": "IMPORTING",
        }) == 1
        db.commit()
        if not claimed:
            return

        is_uploaded = repo.canonical_url.startswith("upload://")
        log_audit_event(
            db,
            audit_id=audit_id,
            stage="IMPORTING",
            state="IN_PROGRESS",
            message=(
                f"Loading uploaded repository '{repo.github_repo}'"
                if is_uploaded
                else f"Starting safe clone of {repo.canonical_url}"
            )
        )

        target_dir = worktree_dir or (settings.WORKTREE_STORAGE_DIR / str(audit_id))

        # Check if local fixture, uploaded archive, or clone remote
        if not target_dir.exists():
            if is_uploaded:
                staged_upload_dir = settings.WORKTREE_STORAGE_DIR / "uploads" / str(repo.id)
                if not staged_upload_dir.exists():
                    raise RuntimeError(
                        "Uploaded repository files are no longer available on disk. Please re-upload the repository."
                    )
                shutil.copytree(staged_upload_dir, target_dir)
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

        languages, frameworks = detect_languages_and_frameworks(target_dir)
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
            AiSecurityScanner()
        ]

        scanner_results = []
        for adapter in adapters:
            meta = adapter.metadata()
            component = getattr(adapter, "tool_name", meta.name.value)
            applicability = None
            try:
                if adapter.supports(languages, frameworks):
                    ctx = adapter.prepare(target_dir)
                    ctx["detected_languages"] = languages
                    ctx["detected_frameworks"] = frameworks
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
            except SandboxUnavailableError:
                result = ScannerExecutionResult(meta.name, "unknown", "UNAVAILABLE", 0, error_code="SANDBOX_UNAVAILABLE")
            except Exception as exc:
                result = ScannerExecutionResult(
                    meta.name, "unknown", "FAILED", 0, error_code=type(exc).__name__
                )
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
            log_audit_event(
                db, audit_id, "SCANNING", result.status, f"{actual_tool}: {result.status}"
            )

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

        log_audit_event(
            db,
            audit_id=audit_id,
            stage="NORMALIZING",
            state="DONE",
            message=f"Normalization complete. Total verified findings: {total_findings}"
        )

        # 3b. SBOM Extraction & Persistence (Step 4, ADR-002)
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
        if audit.target_id and execution_capabilities().get("dynamic") == "AVAILABLE":
            from app.models.models import TargetModel
            from app.dast.pipeline import DastPipeline
            target_obj = db.get(TargetModel, audit.target_id)
            target_url = getattr(target_obj, "url", None) or getattr(target_obj, "primary_url", None) if target_obj else None
            if target_url:
                try:
                    dast_res = DastPipeline.run_scan(target_url=target_url, target_id=audit.target_id, db=db)
                    for df in dast_res.findings:
                        db.add(FindingModel(
                            id=str(uuid.uuid4()),
                            audit_id=audit_id,
                            fingerprint=str(df.get("fingerprint") or uuid.uuid4().hex[:16]),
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
                        id=str(uuid.uuid4()),
                        audit_id=audit_id,
                        scanner="dast_zap",
                        version="2.15.0",
                        status="COMPLETED",
                        duration_ms=int(dast_res.duration_seconds * 1000),
                        findings_count=len(dast_res.findings),
                    ))
                    _record_component(db, audit_id, "dast", "COMPLETED")

                    # Complementary Strix-inspired HTTP probe & Nuclei template scan
                    from app.scanners.httpx_probe import HttpxProbeAdapter
                    from app.scanners.nuclei import NucleiAdapter
                    for dast_cls, dast_name in ((HttpxProbeAdapter, "httpx_probe"), (NucleiAdapter, "nuclei")):
                        inst = dast_cls()
                        res = inst.execute(target_dir, {"target_url": target_url})
                        for rf in res.raw_findings:
                            db.add(FindingModel(
                                id=str(uuid.uuid4()),
                                audit_id=audit_id,
                                fingerprint=str(getattr(rf, "fingerprint", None) or uuid.uuid4().hex[:16]),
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
                            id=str(uuid.uuid4()),
                            audit_id=audit_id,
                            scanner=dast_name,
                            version=res.version,
                            status=res.status,
                            duration_ms=res.duration_ms,
                            findings_count=len(res.raw_findings),
                            error_code=res.error_code,
                        ))
                except Exception as exc:
                    db.add(ScannerRunModel(
                        id=str(uuid.uuid4()),
                        audit_id=audit_id,
                        scanner="dast_zap",
                        version="2.15.0",
                        status="FAILED",
                        duration_ms=0,
                        findings_count=0,
                        error_code=type(exc).__name__,
                    ))
                    _record_component(db, audit_id, "dast", "FAILED")

        if audit.target_id and execution_capabilities().get("runtime_database") == "AVAILABLE":
            from app.scanners.database_runtime import DatabaseRuntimeScanner
            try:
                rt_res = DatabaseRuntimeScanner(db).execute_runtime_scan(audit.target_id)
                rt_findings = rt_res.get("findings") or []
                for rf in rt_findings:
                    db.add(FindingModel(
                        id=str(uuid.uuid4()),
                        audit_id=audit_id,
                        fingerprint=str(getattr(rf, "fingerprint", None) or uuid.uuid4().hex[:16]),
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
                    id=str(uuid.uuid4()),
                    audit_id=audit_id,
                    scanner="database_runtime",
                    version=DatabaseRuntimeScanner.VERSION,
                    status="COMPLETED",
                    duration_ms=0,
                    findings_count=len(rt_findings),
                ))
            except Exception as exc:
                db.add(ScannerRunModel(
                    id=str(uuid.uuid4()),
                    audit_id=audit_id,
                    scanner="database_runtime",
                    version=DatabaseRuntimeScanner.VERSION,
                    status="FAILED",
                    duration_ms=0,
                    findings_count=0,
                    error_code=type(exc).__name__,
                ))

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
        if "DPDP" in scope_set or "BOTH" in scope_set:
            as_of_val = None
            if getattr(settings, "AS_OF_DATE", None):
                try:
                    as_of_val = datetime.strptime(str(settings.AS_OF_DATE)[:10], "%Y-%m-%d").date()
                except (ValueError, TypeError) as exc:
                    import logging
                    logging.getLogger("securescan.worker").warning("Invalid AS_OF_DATE %r: %s", settings.AS_OF_DATE, exc)
            dpdp_controls = evaluate_dpdp_controls(
                db=db,
                audit_id=audit_id,
                as_of_date=as_of_val or date.today()
            )

            _record_component(db, audit_id, "dpdp_controls", "COMPLETED", control_refs=[row.id for row in dpdp_controls])

        coverage = assess_coverage(db, audit)
        try:
            from app.workers.platform_synthesis import materialize_platform_3_0_artifacts

            materialize_platform_3_0_artifacts(
                db,
                audit=audit,
                repo=repo,
                target_dir=target_dir,
                coverage=coverage,
            )
        except Exception:
            db.rollback()
        audit.status = "COMPLETED" if coverage["complete"] else "PARTIAL"
        audit.current_stage = "COMPLETED"
        audit.completed_at = datetime.utcnow()
        audit.coverage_json = {**(audit.coverage_json or {}), "evidence_revision": EVIDENCE_REVISION, "mandatory_coverage": coverage}
        db.commit()

        log_audit_event(
            db,
            audit_id=audit_id,
            stage="CONTROLS",
            state="DONE",
            message="Assessment finished." if coverage["complete"] else "Assessment finished with incomplete mandatory coverage."
        )

    except Exception as exc:
        db.rollback()
        if not claimed:
            raise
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
        if claimed and not worktree_dir:
            purge_worktree(settings.WORKTREE_STORAGE_DIR / str(audit_id))
        db.close()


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

