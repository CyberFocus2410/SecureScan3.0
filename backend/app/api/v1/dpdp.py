"""DPDP API endpoints: controls, questionnaire profile, data flows, and penalty references."""
from uuid import UUID
from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.auth.session_deps import get_optional_authenticated_principal, get_optional_mutation_principal
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import Permission
from app.authorization.resource_isolation import authorize_audit_access
from app.core.db import get_db
from app.core.session import get_session_id
from app.models.models import AuditModel, ControlResultModel, DpdpProfileModel
from app.schemas.control import ControlResult, StatutoryRef
from app.schemas.enums import ControlState, EffectiveDateStatus
from app.dpdp.applicability import DpdpQuestionnaire
from app.dpdp.evidence import DataFlowItem, extract_data_flows_from_worktree
from app.services.evidence_provenance import classify_evidence
from app.services.dpdp_controls import evaluate_dpdp_controls
from app.services.penalties import evaluate_penalty_exposure, LegalExposureResponse
from app.services.policy_loader import get_policy_bundle

router = APIRouter(tags=["DPDP Compliance & Readiness"])


@router.get("/audits/{audit_id}/dpdp/controls", response_model=list[ControlResult])
def get_dpdp_controls(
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
        ControlResultModel.domain == "DPDP"
    ).offset(offset).limit(limit).all()

    if not controls:
        raise HTTPException(status_code=503, detail="Persisted DPDP controls are not verified or unavailable.")

    bundle = get_policy_bundle()
    ctrl_meta = {c.id: c for c in bundle.dpdp_controls.controls}

    result = []
    for c in controls:
        meta = ctrl_meta.get(c.control_id)
        statutory_ref = None
        if meta and meta.legal_source:
            statutory_ref = StatutoryRef(
                source_doc=meta.legal_source.get("document", "DPDP Act 2023"),
                clause=meta.legal_source.get("clause", meta.act_section),
                source_url=meta.legal_source.get("url"),
                mandatory_caveat="Potential legal category; applicability and liability not determined."
            )

        eff_status = EffectiveDateStatus(c.effective_date_status) if c.effective_date_status else EffectiveDateStatus.NOT_DETERMINED

        result.append(ControlResult(
            id=UUID(c.id),
            audit_id=UUID(c.audit_id),
            control_id=c.control_id,
            domain="DPDP",
            title=meta.title if meta else c.control_id,
            state=ControlState(c.state),
            readiness_label=c.readiness_label,
            effective_date_status=eff_status,
            effective_date=c.effective_date,
            rationale=c.rationale,
            evidence_tier=c.evidence_tier,
            statutory_ref=statutory_ref
        ))

    return result


@router.post("/audits/{audit_id}/dpdp/profile", status_code=status.HTTP_202_ACCEPTED)
def submit_dpdp_profile(
    audit_id: UUID,
    questionnaire: DpdpQuestionnaire,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_mutation_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """
    Submits or updates organizational answers to the applicability questionnaire.
    Refreshes DPDP readiness evaluation (202 Accepted).
    """
    authorize_audit_access(db, audit_id=str(audit_id), principal=principal, session_id=session_id, permission=Permission.PROJECT_ADMIN)

    profile_dict = questionnaire.model_dump()

    prof = db.query(DpdpProfileModel).filter(DpdpProfileModel.audit_id == str(audit_id)).first()
    if not prof:
        import uuid
        prof = DpdpProfileModel(
            id=str(uuid.uuid4()),
            audit_id=str(audit_id),
            answers=profile_dict
        )
        db.add(prof)
    else:
        prof.answers = profile_dict

    db.commit()

    # Re-evaluate DPDP controls with updated profile
    evaluate_dpdp_controls(db, str(audit_id), profile_answers=profile_dict)

    return {
        "status": "ACCEPTED",
        "message": "DPDP profile updated and controls reassessed.",
        "audit_id": str(audit_id)
    }


@router.get("/audits/{audit_id}/dpdp/data-flows", response_model=list[DataFlowItem])
def get_dpdp_data_flows(
    audit_id: UUID,
    response: Response,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    audit = authorize_audit_access(db, audit_id=str(audit_id), principal=principal, session_id=session_id, permission=Permission.ASSESSMENT_READ)

    flows = (audit.coverage_json or {}).get("dpdp_data_flows")
    if not isinstance(flows, list):
        raise HTTPException(status_code=503, detail="Persisted data-flow evidence is not verified or unavailable.")
    response.headers["X-SecureScan-Evidence-Status"] = audit.evidence_status
    return flows


@router.get("/audits/{audit_id}/legal-exposure", response_model=LegalExposureResponse)
def get_legal_exposure(
    audit_id: UUID,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    authorize_audit_access(db, audit_id=str(audit_id), principal=principal, session_id=session_id, permission=Permission.REPORT_READ)

    items = evaluate_penalty_exposure(db, str(audit_id))
    return LegalExposureResponse(items=items)


@router.get("/audits/{audit_id}/dpdp/readiness")
def get_dpdp_readiness(
    audit_id: UUID,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Retrieve a persisted readiness snapshot without reevaluating source."""
    audit = authorize_audit_access(db, audit_id=str(audit_id), principal=principal, session_id=session_id, permission=Permission.REPORT_READ)

    snapshot = (audit.coverage_json or {}).get("dpdp_readiness")
    if not isinstance(snapshot, dict):
        raise HTTPException(status_code=503, detail="Persisted DPDP readiness evidence is not verified or unavailable.")
    return {
        **snapshot, "evidence_status": audit.evidence_status,
        "evidence_classification": classify_evidence(audit.evidence_status, status=audit.status),
    }
