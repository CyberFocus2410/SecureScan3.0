"""Reports API router (FR-RPT, FR-ACC)."""
import os
from fastapi import APIRouter, Depends, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.auth.session_deps import get_optional_authenticated_principal, get_optional_mutation_principal
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import Permission
from app.authorization.resource_isolation import authorize_audit_access, authorize_report_access
from app.core.db import get_db
from app.core.session import get_session_id
from app.core.errors import AuditNotFoundError, UnauthorizedSessionError
from app.models.models import AuditModel, RepositoryModel, SbomComponentModel
from app.schemas.report import ReportCreateRequest, ReportResponse
from app.services.reports import create_or_run_report, get_report_artifact
from app.services.assessment_outcome import assess_coverage
from app.services.sbom import generate_cyclonedx_1_6_json, generate_spdx_2_3_json
from app.core.sbom_evidence import serialize_component
from app.reporting.sarif_export import generate_sarif_report
from app.reporting.markdown_export import generate_markdown_report
from app.services.fix_pack import FixPackGenerator
from fastapi.responses import Response

router = APIRouter(tags=["Reports"])


@router.post("/audits/{audit_id}/reports", status_code=status.HTTP_202_ACCEPTED)
def request_report_generation(
    audit_id: str,
    payload: ReportCreateRequest,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_mutation_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """
    Generate an auditor-grade report artifact (PDF or JSON).
    Returns 202 Accepted with the report identifier.
    """
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.EVIDENCE_EXPORT)
    report = create_or_run_report(
        audit_id=audit_id,
        format_str=payload.format,
        session_id=audit.session_id,
        db=db
    )
    return {
        "report_id": report.id,
        "status": report.status,
        "format": report.format
    }


@router.get("/reports/{report_id}", response_model=ReportResponse)
def get_report_status(
    report_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Retrieve metadata, status, and download URL for a generated report."""
    _, audit = authorize_report_access(db, report_id=report_id, principal=principal, session_id=session_id, permission=Permission.REPORT_READ)
    report, _, _ = get_report_artifact(report_id=report_id, session_id=audit.session_id, db=db)
    return ReportResponse(
        id=report.id,
        audit_id=report.audit_id,
        format=report.format,
        status=report.status,
        evidence_status=report.evidence_status,
        download_url=f"/api/v1/reports/{report.id}/download",
        expires_at=report.expires_at,
        created_at=report.created_at
    )


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """
    Download the generated report artifact.
    Enforces tenant/project or legacy session capability ID and safe filename.
    """
    _, audit = authorize_report_access(db, report_id=report_id, principal=principal, session_id=session_id, permission=Permission.REPORT_READ)
    report, file_path, filename = get_report_artifact(report_id=report_id, session_id=audit.session_id, db=db)
    media_type = "application/pdf" if report.format == "pdf" else "application/json"

    return FileResponse(
        path=file_path,
        media_type=media_type,
        filename=filename,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "X-SecureScan-Evidence-Status": report.evidence_status,
            "Content-Disposition": f'attachment; filename="{filename}"'
        }
    )


def _export_sbom(db, audit_id, principal, session_id, response, generate):
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.EVIDENCE_EXPORT)

    repo = db.get(RepositoryModel, audit.repository_id)
    components = [
        serialize_component(item)
        for item in db.query(SbomComponentModel).filter_by(audit_id=audit.id)
    ]
    coverage = assess_coverage(db, audit, sbom_components=components)
    historical = audit.evidence_status != "CURRENT_PIPELINE"
    eligible = not historical and audit.status == "COMPLETED" and coverage["complete"]
    unknown_scope = any(item["scope"] is None for item in components)
    provenance = {
        "evidence_status": audit.evidence_status,
        "historical": str(historical).lower(),
        "eligible_for_current_assurance": str(eligible).lower(),
        "audited_revision": audit.commit_sha or "UNKNOWN",
        "pipeline_revision": (audit.coverage_json or {}).get("evidence_revision") or "UNKNOWN",
        "sbom_coverage": coverage["components"]["sbom"] if not historical else "NOT_VERIFIED",
        "mandatory_coverage": "COMPLETE" if coverage["complete"] and not historical else "INCOMPLETE_OR_UNVERIFIED",
        "component_scope": "UNKNOWN_OR_UNVERIFIED" if unknown_scope
                           or historical or coverage["components"]["sbom"] != "COMPLETED" else "VALIDATED",
        "scope_basis": "Declared production inventory; installation and runtime reachability are unverified.",
        "limitations": (
            "Historical evidence requires reassessment."
            if historical else "Mandatory coverage is incomplete or unverified."
            if not eligible else "Scoped root dependency inventory; a complete dependency graph is not verified."
        ),
    }
    if unknown_scope:
        provenance["limitations"] += " Missing component scope is unknown; format defaults are unverified."
    response.headers["X-SecureScan-Evidence-Status"] = audit.evidence_status
    return generate(repo.github_repo if repo else "project", audit.commit_sha or None,
                    components, provenance=provenance)


@router.get("/audits/{audit_id}/sbom/cyclonedx")
def get_cyclonedx_sbom(
    audit_id: str, response: Response,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db),
):
    return _export_sbom(db, audit_id, principal, session_id, response, generate_cyclonedx_1_6_json)


@router.get("/audits/{audit_id}/sbom/spdx")
def get_spdx_sbom(
    audit_id: str, response: Response,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db),
):
    return _export_sbom(db, audit_id, principal, session_id, response, generate_spdx_2_3_json)


@router.get("/audits/{audit_id}/sarif")
def get_sarif_export(
    audit_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Export standard OASIS SARIF 2.1.0 JSON representation for GitHub Code Scanning."""
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.EVIDENCE_EXPORT)

    sarif_str = generate_sarif_report(audit_id=audit_id, db=db)
    return Response(content=sarif_str, media_type="application/sarif+json")


@router.get("/audits/{audit_id}/markdown")
def get_markdown_export(
    audit_id: str,
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Export comprehensive Developer Markdown audit report."""
    authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.REPORT_READ)

    md_str = generate_markdown_report(audit_id=audit_id, db=db)
    return Response(content=md_str, media_type="text/markdown")


@router.get("/audits/{audit_id}/fix-pack")
def get_fix_pack_export(
    audit_id: str,
    format: str = "json",
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    session_id: str = Depends(get_session_id),
    db: Session = Depends(get_db)
):
    """Export self-contained remediation Fix Pack (checklist, diffs, agent prompts)."""
    audit = authorize_audit_access(db, audit_id=audit_id, principal=principal, session_id=session_id, permission=Permission.EVIDENCE_EXPORT)

    repo = db.query(RepositoryModel).filter(RepositoryModel.id == audit.repository_id).first()
    target_name = repo.canonical_url if repo else "target"

    findings = [
        {
            "id": f.id,
            "rule_id": f.rule_id,
            "title": f.title,
            "description": getattr(f, "description", None),
            "severity": getattr(f, "severity", None),
            "priority": getattr(f, "priority", None),
            "confidence": getattr(f, "confidence", None),
            "scanner_name": getattr(f, "tool", None) or getattr(f, "scanner_name", None),
            "cwe_ids": getattr(f, "cwe_ids", None),
            "owasp_refs": getattr(f, "owasp_refs", None),
            "file_path": f.file_path,
            "start_line": f.start_line,
            "snippet": getattr(f, "redacted_snippet", None),
            "how_to_fix": getattr(f, "how_to_fix", None),
            "technical_fix": getattr(f, "technical_fix", None),
            "validation_steps": getattr(f, "validation_steps", None),
        }
        for f in audit.findings
    ]
    pack = FixPackGenerator.generate_scan_fix_pack(
        scan_id=audit_id,
        target=target_name,
        findings=findings,
    )

    if format.lower() == "markdown" or format.lower() == "md":
        return Response(content=pack.to_markdown(), media_type="text/markdown")

    return {
        "scan_id": pack.scan_id,
        "target": pack.target,
        "total_fixes": pack.total_fixes,
        "artifacts": [a.to_dict() for a in pack.artifacts]
    }


