"""Audit initiation, status, and event streaming endpoints."""
import uuid
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.auth.session_deps import get_optional_authenticated_principal, get_optional_mutation_principal
from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission
from app.authorization.resource_isolation import (
    apply_tenant_scope_filter,
    authorize_audit_access,
    authorize_repository_access,
    authorize_target_access,
)
from app.core.db import get_db
from app.core.session import get_session_id
from app.core.config import settings
from urllib.parse import urlparse
from app.core.assessment_execution import execution_capabilities, require_static_execution
from app.core.errors import (
    RepoNotFoundError,
    AuditNotFoundError,
    UnauthorizedSessionError
)
from app.models.models import RepositoryAccessModel, AuditModel, RepositoryModel, AuditEventModel, FindingModel, TargetModel
from app.schemas.audit import Audit, AuditCreate, AuditEvent, MandatoryCoverage
from app.workers.audit_worker import (
    check_session_quotas_and_dedupe,
    execute_import_pipeline,
    log_audit_event
)
from app.services.assessment_outcome import assess_coverage
from app.services.evidence_provenance import classify_evidence
from app.services.risk_intelligence import RiskIntelligenceEngine
from app.services.attack_chains import AttackChainCorrelator
from app.services.attack_surface import AttackSurfaceGenerator
from app.services.targets import assert_target_can_be_scanned


router = APIRouter(prefix="/audits", tags=["Audits"])


@router.get("")
def list_session_audits(
    q: Optional[str] = Query(default=None, max_length=120),
    organization_id: Optional[str] = Query(default=None),
    project_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """List all audits belonging to the authorized tenant scope or legacy session."""
    if principal is not None:
        query = apply_tenant_scope_filter(db.query(AuditModel), AuditModel, db, principal, Permission.ASSESSMENT_READ)
        if organization_id:
            query = query.filter(AuditModel.organization_id == organization_id)
        if project_id:
            query = query.filter(AuditModel.project_id == project_id)
        if q:
            like = f"%{q.strip()}%"
            query = query.join(RepositoryModel, RepositoryModel.id == AuditModel.repository_id).filter(
                RepositoryModel.canonical_url.ilike(like)
            )
        audits = query.order_by(AuditModel.created_at.desc()).offset(offset).limit(limit).all()
    else:
        audits = (
            db.query(AuditModel)
            .join(RepositoryModel, RepositoryModel.id == AuditModel.repository_id)
            .outerjoin(TargetModel, TargetModel.id == AuditModel.target_id)
            .filter(
                AuditModel.organization_id.is_(None),
                AuditModel.project_id.is_(None),
                AuditModel.session_id == session_id,
                RepositoryModel.organization_id.is_(None),
                RepositoryModel.project_id.is_(None),
                (AuditModel.target_id.is_(None)) | (TargetModel.organization_id.is_(None)),
            )
            .order_by(AuditModel.created_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

    res = []
    for a in audits:
        repo = db.query(RepositoryModel).filter(RepositoryModel.id == a.repository_id).first()
        res.append({
            "id": a.id,
            "organization_id": a.organization_id,
            "project_id": a.project_id,
            "repository_id": a.repository_id,
            "target_url": repo.canonical_url if repo else (repo.github_repo if repo else "Target"),
            "commit_sha": a.commit_sha,
            "scopes": a.scopes,
            "status": a.status,
            "evidence_status": a.evidence_status,
            "evidence_classification": classify_evidence(a.evidence_status, status=a.status),
            "current_stage": a.current_stage,
            "findings_count": len(a.findings),
            "created_at": a.created_at.isoformat() if a.created_at else None,
            "completed_at": a.completed_at.isoformat() if a.completed_at else None,
        })
    return res


@router.post("", status_code=status.HTTP_202_ACCEPTED)
def start_audit(
    payload: AuditCreate,
    background_tasks: BackgroundTasks,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_mutation_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """
    Queue a new audit for the specified repository (FR-AUD-01, D-11).
    Enforces tenant/project isolation or legacy per-session quotas and deduplication.
    """
    if payload.repository_id is not None:
        repo = authorize_repository_access(
            db,
            repo_id=str(payload.repository_id),
            principal=principal,
            session_id=session_id,
            permission=Permission.REPOSITORY_READ,
        )

        if principal is not None:
            if payload.organization_id and payload.organization_id != repo.organization_id:
                raise HTTPException(status_code=404, detail="Resource not found.")
            if payload.project_id and payload.project_id != repo.project_id:
                raise HTTPException(status_code=404, detail="Resource not found.")
            try:
                require_authorized(
                    db,
                    AuthorizationRequest(
                        principal=principal,
                        permission=Permission.ASSESSMENT_EXECUTE,
                        organization_id=repo.organization_id,
                        project_id=repo.project_id,
                        resource_type="repository",
                        resource_id=repo.id,
                    ),
                    not_found_on_deny=True,
                )
            except AuthorizationDeniedError as exc:
                raise HTTPException(status_code=exc.status_code, detail="Assessment execution is unavailable or forbidden.") from exc

        if payload.target_id:
            target = authorize_target_access(
                db,
                target_id=str(payload.target_id),
                principal=principal,
                session_id=session_id,
                permission=Permission.PROJECT_READ,
            )
            if principal is not None and (target.organization_id != repo.organization_id or target.project_id != repo.project_id):
                raise HTTPException(status_code=404, detail="Resource not found.")
            assert_target_can_be_scanned(db, target.id, requires_active_testing=False)
    else:
        if not payload.target_id:
            raise HTTPException(status_code=422, detail="Either repository_id or target_id must be supplied.")
        target = authorize_target_access(
            db,
            target_id=str(payload.target_id),
            principal=principal,
            session_id=session_id,
            permission=Permission.PROJECT_READ,
        )
        if principal is not None:
            org_id = payload.organization_id or target.organization_id
            proj_id = payload.project_id or target.project_id
            if (payload.organization_id and payload.organization_id != target.organization_id) or (
                payload.project_id and payload.project_id != target.project_id
            ):
                raise HTTPException(status_code=404, detail="Resource not found.")
            try:
                require_authorized(
                    db,
                    AuthorizationRequest(
                        principal=principal,
                        permission=Permission.ASSESSMENT_EXECUTE,
                        organization_id=org_id,
                        project_id=proj_id,
                        resource_type="target",
                        resource_id=target.id,
                    ),
                    not_found_on_deny=True,
                )
            except AuthorizationDeniedError as exc:
                raise HTTPException(status_code=exc.status_code, detail="Assessment execution is unavailable or forbidden.") from exc
        assert_target_can_be_scanned(db, target.id, requires_active_testing=False)
        parsed_host = (urlparse(target.url).hostname or "web-target").lower()
        web_canonical = f"web://{parsed_host}"
        repo_q = db.query(RepositoryModel).filter(RepositoryModel.canonical_url == web_canonical)
        if target.organization_id:
            repo_q = repo_q.filter(
                RepositoryModel.organization_id == target.organization_id,
                RepositoryModel.project_id == target.project_id,
            )
        else:
            repo_q = repo_q.filter(RepositoryModel.organization_id.is_(None))
        repo = repo_q.first()
        if not repo:
            repo = RepositoryModel(
                id=str(uuid.uuid4()),
                organization_id=target.organization_id,
                project_id=target.project_id,
                github_owner="web-target",
                github_repo=parsed_host[:100],
                canonical_url=web_canonical,
                default_branch="main",
            )
            db.add(repo)
            db.flush()
            if principal is None:
                db.add(RepositoryAccessModel(repository_id=repo.id, session_id=session_id))
            db.commit()
            db.refresh(repo)

    require_static_execution()
    if any(scope.value == "DAST" for scope in payload.scopes) or payload.target_id:
        if execution_capabilities().get("dynamic") != "AVAILABLE":
            raise HTTPException(status_code=503, detail="Dynamic assessment is unavailable.")

    # Enforce concurrency and deduplication quotas
    check_session_quotas_and_dedupe(
        db=db,
        session_id=session_id,
        repository_id=str(repo.id),
        commit_sha=payload.commit_sha
    )

    audit_id = str(uuid.uuid4())
    scopes = [s.value for s in payload.scopes]

    new_audit = AuditModel(
        id=audit_id,
        organization_id=repo.organization_id,
        project_id=repo.project_id,
        repository_id=repo.id,
        session_id=session_id,
        target_id=payload.target_id,
        commit_sha=payload.commit_sha,
        scopes=scopes,
        status="QUEUED",
        current_stage="QUEUED",
        coverage_json={"intensity": payload.intensity},
        created_at=datetime.utcnow()
    )
    db.add(new_audit)
    db.commit()
    db.refresh(new_audit)

    log_audit_event(
        db,
        audit_id=audit_id,
        stage="QUEUED",
        state="IN_PROGRESS",
        message="Audit submitted and queued for ingestion."
    )

    try:
        from redis import Redis
        from rq import Queue

        with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.5, socket_timeout=0.5) as connection:
            Queue(settings.RQ_QUEUE_NAME, connection=connection).enqueue(
                execute_import_pipeline, audit_id, job_id=audit_id
            )
    except Exception:
        if settings.ENVIRONMENT.lower() in ("development", "dev") and settings.EXECUTION_ENABLED:
            background_tasks.add_task(execute_import_pipeline, audit_id)
        else:
            db.query(AuditModel).filter_by(id=audit_id, status="QUEUED").update({
                "status": "FAILED", "current_stage": "FAILED", "completed_at": datetime.utcnow(),
            })
            db.commit()
            log_audit_event(db, audit_id, "FAILED", "ERROR", "Audit queue submission failed.")
            raise HTTPException(status_code=503, detail="Required audit queue is unavailable.")

    try:
        from app.execution.scheduler import ExecutionScheduler

        sched = ExecutionScheduler(settings.EVIDENCE_STORAGE_DIR / "execution_scheduler.db")
        sched.enqueue(
            tenant_id=str(new_audit.organization_id or session_id),
            engine_id="audit_pipeline",
            idempotency_key=f"audit:{audit_id}",
        )
    except Exception:
        pass

    return {
        "audit_id": audit_id,
        "status": "QUEUED",
        "created_at": new_audit.created_at.isoformat(),
        "poll_url": f"/api/v1/audits/{audit_id}"
    }


@router.get("/{audit_id}", response_model=Audit)
def get_audit(
    audit_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Retrieve audit lifecycle status and coverage summary (FR-ACC-01)."""
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    result = Audit.model_validate(audit)
    if audit.mandatory_coverage is not None:
        result.mandatory_coverage = MandatoryCoverage.model_validate(assess_coverage(db, audit))
    return result


@router.get("/{audit_id}/events", response_model=list[AuditEvent])
def get_audit_events(
    audit_id: str,
    limit: int = Query(default=500, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Retrieve ordered pipeline execution event stream for audit."""
    authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    events = db.query(AuditEventModel).filter(
        AuditEventModel.audit_id == audit_id
    ).order_by(AuditEventModel.timestamp.asc()).offset(offset).limit(limit).all()

    return events


@router.post("/{audit_id}/cancel")
def cancel_audit(
    audit_id: str,
    cooperative: bool = Query(
        default=False,
        description="When true, signal an active IMPORTING/SCANNING/NORMALIZING audit to abort cooperatively.",
    ),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_mutation_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Cancel a queued audit, or cooperatively request cancellation when cooperative=true."""
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.PROJECT_ADMIN)

    def _signal_cancel_backends() -> None:
        try:
            from redis import Redis
            from rq.job import Job

            with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.5, socket_timeout=0.5) as conn:
                conn.setex(f"securescan:audit:cancel:{audit_id}", 3600, "1")
                try:
                    rq_job = Job.fetch(audit_id, connection=conn)
                    rq_job.cancel()
                except Exception:
                    pass
        except Exception:
            pass
        try:
            from app.execution.scheduler import ExecutionScheduler

            sched_db = settings.EVIDENCE_STORAGE_DIR / "execution_scheduler.db"
            if sched_db.exists():
                sched = ExecutionScheduler(sched_db)
                with sched._conn() as conn:
                    row = conn.execute(
                        "SELECT job_id, tenant_id FROM execution_jobs WHERE idempotency_key = ?",
                        (f"{audit.organization_id or audit.session_id}:audit:{audit_id}",),
                    ).fetchone()
                if row:
                    sched.cancel_job(row["job_id"], tenant_id=row["tenant_id"])
        except Exception:
            pass

    cancelled = db.query(AuditModel).filter_by(id=audit_id, status="QUEUED").update({
        "status": "FAILED",
        "current_stage": "CANCELLED",
        "completed_at": datetime.utcnow(),
    })
    if cancelled:
        db.commit()
        _signal_cancel_backends()
        log_audit_event(
            db, audit_id=audit_id, stage="CANCELLED", state="FAILED",
            message="Queued audit cancelled before execution.",
        )
        return {"audit_id": audit_id, "status": "FAILED", "message": "Queued audit cancelled."}

    db.rollback()
    db.refresh(audit)
    if audit.current_stage == "CANCELLED":
        return {"audit_id": audit_id, "status": audit.status, "message": "Audit was already cancelled."}

    if cooperative and audit.status in ("IMPORTING", "SCANNING", "NORMALIZING"):
        audit.coverage_json = {**(audit.coverage_json or {}), "cancel_requested": True}
        db.commit()
        _signal_cancel_backends()
        log_audit_event(
            db,
            audit_id=audit_id,
            stage="CANCEL_REQUESTED",
            state="FAILED",
            message="Cooperative cancellation requested for active audit.",
        )
        return {
            "audit_id": audit_id,
            "status": audit.status,
            "cancel_requested": True,
            "message": "Cooperative cancellation requested.",
        }

    raise HTTPException(status_code=409, detail="Only queued audits can be cancelled safely.")


@router.get("/{audit_id}/risk-intelligence")
def get_audit_risk_intelligence(
    audit_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Retrieve multi-dimensional risk scores (Security, Privacy, Infra, Supply Chain, DPDP) and compound attack chains."""
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    findings_raw = [
        {
            "id": f.id,
            "rule_id": f.rule_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "priority": getattr(f, "priority", None) or ("P0" if f.severity == "CRITICAL" else "P1" if f.severity == "HIGH" else "P2"),
            "confidence": f.confidence,
            "category": f.category,
            "scanner_name": f.scanner_name,
            "engine": f.scanner_name,
            "file_path": f.file_path,
            "start_line": f.start_line,
            "verified_state": getattr(f, "verified_state", None) or "UNVERIFIED"
        }
        for f in audit.findings
    ]

    report = RiskIntelligenceEngine.evaluate(findings_raw)
    chains = AttackChainCorrelator.correlate(findings_raw)
    surface = AttackSurfaceGenerator.generate(
        findings=findings_raw,
        repo_name=audit.repository.github_repo if audit.repository else None
    )

    return {
        "audit_id": audit_id,
        "priority_counts": report.priority_counts,
        "severity_counts": report.severity_counts,
        "scores": {
            "security_score": report.scores.security_score,
            "privacy_score": report.scores.privacy_score,
            "infrastructure_score": report.scores.infrastructure_score,
            "supply_chain_score": report.scores.supply_chain_score,
            "dpdp_readiness_score": report.scores.dpdp_readiness_score,
            "overall_rating": report.scores.overall_rating,
            "hard_cap_applied": report.scores.hard_cap_applied,
            "hard_cap_reasons": report.scores.hard_cap_reasons,
            "methodology": report.scores.methodology,
        },
        "attack_chains": [c.to_dict() for c in chains],
        "attack_surface": surface,
        "findings_count": report.findings_count,
        "confirmed_exploitable_count": report.confirmed_exploitable_count
    }


@router.get("/{audit_id}/attack-surface")
def get_attack_surface(
    audit_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Retrieve visual attack surface topology map (nodes and edges) for the audit."""
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    findings_raw = [
        {
            "id": f.id,
            "rule_id": f.rule_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "priority": getattr(f, "priority", "P2"),
            "category": f.category,
            "file_path": f.file_path,
        }
        for f in audit.findings
    ]
    return AttackSurfaceGenerator.generate(
        findings=findings_raw,
        repo_name=audit.repository.github_repo if audit.repository else None
    )



@router.get("/{audit_id}/compare")
def compare_audits(
    audit_id: str,
    base_audit_id: str = Query(..., description="ID of baseline audit to compare against"),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db)
):
    """Compare two audit runs: identify new, fixed, unchanged, and regressed vulnerabilities."""
    curr_audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)
    base_audit = authorize_audit_access(db, audit_id=base_audit_id, principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)
    if principal is not None and (curr_audit.organization_id != base_audit.organization_id or curr_audit.project_id != base_audit.project_id):
        raise HTTPException(status_code=404, detail="Resource not found.")

    # Pick one deterministic representative per fingerprint on each side, then
    # classify against the complete audits before taking a page.
    f = FindingModel
    pairs = db.query(
        f.fingerprint,
        func.max(case((f.audit_id == base_audit_id, f.id))).label("base_id"),
        func.max(case((f.audit_id == audit_id, f.id))).label("current_id"),
    ).filter(f.audit_id.in_([base_audit_id, audit_id])).group_by(f.fingerprint).subquery()
    kind = case(
        (pairs.c.current_id.is_(None), "fixed"),
        (pairs.c.base_id.is_(None), "new"),
        (f.status == "regressed", "regressed"),
        else_="unchanged",
    ).label("kind")
    comparison = db.query(kind, pairs.c.fingerprint, f.id, f.rule_id, f.title, f.severity, f.priority, f.file_path).select_from(
        pairs
    ).join(f, f.id == func.coalesce(pairs.c.current_id, pairs.c.base_id)).subquery()
    totals = dict(db.query(comparison.c.kind, func.count()).group_by(comparison.c.kind).all())
    groups = {key: [] for key in ("fixed", "new", "regressed", "unchanged")}
    page = db.query(comparison).order_by(comparison.c.fingerprint).offset(offset).limit(limit)
    for row in page:
        groups[row.kind].append({
            "id": row.id, "rule_id": row.rule_id, "title": row.title, "severity": row.severity,
            "priority": row.priority or "P2", "file_path": row.file_path,
        })

    def score_all_findings(scan_id: str):
        rows = db.query(f.rule_id, f.title, f.severity, f.priority, f.category, f.scanner_name, f.file_path).filter(
            f.audit_id == scan_id
        ).yield_per(500)
        return RiskIntelligenceEngine.evaluate(row._mapping for row in rows)

    base_report = score_all_findings(base_audit_id)
    curr_report = score_all_findings(audit_id)

    return {
        "current_audit_id": audit_id,
        "base_audit_id": base_audit_id,
        "evidence_classification": {
            "current": classify_evidence(curr_audit.evidence_status, status=curr_audit.status),
            "base": classify_evidence(base_audit.evidence_status, status=base_audit.status),
        },
        "summary": {
            "fixed_count": totals.get("fixed", 0),
            "new_count": totals.get("new", 0),
            "unchanged_count": totals.get("unchanged", 0),
            "regressed_count": totals.get("regressed", 0),
            "score_deltas": {
                "security_score_delta": curr_report.scores.security_score - base_report.scores.security_score,
                "privacy_score_delta": curr_report.scores.privacy_score - base_report.scores.privacy_score,
                "infrastructure_score_delta": curr_report.scores.infrastructure_score - base_report.scores.infrastructure_score,
                "supply_chain_score_delta": curr_report.scores.supply_chain_score - base_report.scores.supply_chain_score,
            }
        },
        "fixed_findings": groups["fixed"],
        "new_findings": groups["new"],
        "unchanged_findings": groups["unchanged"],
        "regressed_findings": groups["regressed"],
        "base_scores": {
            "security_score": base_report.scores.security_score,
            "overall_rating": base_report.scores.overall_rating
        },
        "current_scores": {
            "security_score": curr_report.scores.security_score,
            "overall_rating": curr_report.scores.overall_rating
        }
    }

