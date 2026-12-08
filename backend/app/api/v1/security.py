"""Security API routes: controls evaluation, coverage ratio, and remediations."""
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Header, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.session_deps import get_optional_authenticated_principal
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import Permission
from app.authorization.resource_isolation import authorize_audit_access
from app.core.db import get_db
from app.core.session import get_session_id
from app.models.models import AuditModel, ControlResultModel, RemediationActionModel
from app.schemas.control import ControlResult, SecurityCoverageResponse, SecurityCoverageSummary
from app.schemas.remediation import RemediationAction
from app.schemas.enums import ControlState
from app.services.evidence_provenance import classify_evidence
from app.services.assessment_outcome import assess_coverage
from app.services.policy_loader import get_policy_bundle
from app.services.security_controls import coverage_from_state_counts

router = APIRouter(tags=["Security Controls"])


@router.get("/audits/{audit_id}/security/controls", response_model=list[ControlResult])
def get_security_controls(
    audit_id: UUID,
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    authorize_audit_access(db, audit_id=str(audit_id), principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    controls = db.query(ControlResultModel).filter(
        ControlResultModel.audit_id == str(audit_id),
        ControlResultModel.domain == "SECURITY"
    ).offset(offset).limit(limit).all()

    bundle = get_policy_bundle()
    ctrl_meta = {c.id: c.title for c in bundle.security_controls.controls}

    result = []
    for c in controls:
        result.append(ControlResult(
            id=UUID(c.id),
            audit_id=UUID(c.audit_id),
            control_id=c.control_id,
            domain="SECURITY",
            title=ctrl_meta.get(c.control_id, c.control_id),
            state=ControlState(c.state),
            rationale=c.rationale,
            evidence_tier=c.evidence_tier
        ))
    return result


@router.get("/audits/{audit_id}/security/coverage", response_model=SecurityCoverageResponse)
def get_security_coverage(
    audit_id: UUID,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db)
):
    audit = authorize_audit_access(db, audit_id=str(audit_id), principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    query = db.query(ControlResultModel).filter_by(audit_id=str(audit_id), domain="SECURITY")
    counts = query.with_entities(ControlResultModel.state, func.count()).group_by(ControlResultModel.state)
    summary_data = coverage_from_state_counts(dict(counts.all()))
    control_models = query.order_by(ControlResultModel.control_id, ControlResultModel.id).offset(offset).limit(limit).all()
    bundle = get_policy_bundle()
    ctrl_meta = {c.id: c.title for c in bundle.security_controls.controls}

    controls = [
        ControlResult(
            id=UUID(c.id),
            audit_id=UUID(c.audit_id),
            control_id=c.control_id,
            domain="SECURITY",
            title=ctrl_meta.get(c.control_id, c.control_id),
            state=ControlState(c.state),
            rationale=c.rationale,
            evidence_tier=c.evidence_tier
        )
        for c in control_models
    ]

    summary = SecurityCoverageSummary(
        total_controls=summary_data.total_controls,
        evidenced_pass=summary_data.pass_evidenced_count,
        evidenced_fail=summary_data.fail_evidenced_count,
        potential_gap=summary_data.potential_gap_count,
        not_verified=summary_data.not_verified_count,
        not_applicable=summary_data.not_applicable_count,
        error=summary_data.error_count,
        applicable_controls=summary_data.applicable_controls,
        evidenced_controls=summary_data.evidenced_controls,
        coverage_ratio=summary_data.coverage_ratio,
        denominator=summary_data.applicable_controls
    )

    return SecurityCoverageResponse(
        summary=summary, controls=controls, evidence_status=audit.evidence_status,
        evidence_classification=classify_evidence(audit.evidence_status, status=audit.status),
        mandatory_coverage=assess_coverage(db, audit),
    )


@router.get("/audits/{audit_id}/remediations", response_model=list[RemediationAction])
def get_remediations(
    audit_id: UUID,
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    authorize_audit_access(db, audit_id=str(audit_id), principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    remediations = db.query(RemediationActionModel).filter(
        RemediationActionModel.audit_id == str(audit_id)
    ).offset(offset).limit(limit).all()

    return [
        RemediationAction(
            id=UUID(r.id),
            audit_id=UUID(r.audit_id),
            priority=r.priority,
            action_type=r.action_type,
            target_id=r.target_id,
            title=r.title,
            steps=r.steps or [],
            validation_method=r.validation_method
        )
        for r in remediations
    ]
