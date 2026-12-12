"""Report generation service (FR-RPT, FR-ACC)."""
import os
import re
import uuid
from pathlib import Path
from datetime import datetime, timedelta
from sqlalchemy.orm import Session

from app.models.models import AuditModel, RepositoryModel, ReportArtifactModel, EVIDENCE_REVISION
from app.reporting.json_export import generate_json_report
from app.reporting.pdf_export import generate_pdf_report
from app.core.config import settings
from app.core.errors import (
    AuditNotFoundError,
    UnauthorizedSessionError,
    SecureScanException,
    ErrorCode
)


REPORTS_STORAGE_DIR = str(settings.REPORTS_STORAGE_DIR)


def create_or_run_report(audit_id: str, format_str: str, session_id: str, db: Session) -> ReportArtifactModel:
    """Generate and persist a report artifact (PDF or JSON) with 24-hour expiry."""
    audit = db.query(AuditModel).filter(AuditModel.id == audit_id).first()
    if not audit:
        raise AuditNotFoundError(f"Audit '{audit_id}' not found.")

    if audit.session_id != session_id:
        raise UnauthorizedSessionError("Unauthorized session access.")

    format_clean = format_str.lower().strip()
    if format_clean not in ("pdf", "json"):
        raise SecureScanException(
            code=ErrorCode.ERR_VALIDATION_ERROR,
            message="Invalid report format. Only 'pdf' and 'json' are supported.",
            status_code=400
        )

    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", audit_id):
        raise SecureScanException(
            code=ErrorCode.ERR_VALIDATION_ERROR,
            message="Invalid audit identifier.",
            status_code=400,
        )

    from app.core.storage_paths import report_audit_dir

    report_id = str(uuid.uuid4())
    base_real = os.path.realpath(REPORTS_STORAGE_DIR)
    os.makedirs(base_real, exist_ok=True)
    try:
        audit_reports_dir = str(
            report_audit_dir(
                audit_id,
                organization_id=audit.organization_id,
                project_id=audit.project_id,
                base_dir=Path(base_real),
            )
        )
    except ValueError:
        raise SecureScanException(
            code=ErrorCode.ERR_VALIDATION_ERROR,
            message="Invalid report directory.",
            status_code=400,
        )
    os.makedirs(audit_reports_dir, exist_ok=True)

    file_name = f"{report_id}.{format_clean}"
    storage_path = os.path.realpath(os.path.join(audit_reports_dir, file_name))
    if not storage_path.startswith(audit_reports_dir + os.sep):
        raise SecureScanException(
            code=ErrorCode.ERR_VALIDATION_ERROR,
            message="Invalid report path.",
            status_code=400,
        )

    # Generate content
    if format_clean == "json":
        content = generate_json_report(audit_id, db)
        with open(storage_path, "w", encoding="utf-8") as f:
            f.write(content)
    else:  # pdf
        pdf_bytes = generate_pdf_report(audit_id, db)
        with open(storage_path, "wb") as f:
            f.write(pdf_bytes)

    # Persist report record with 24h expiry
    now = datetime.utcnow()
    expires_at = now + timedelta(hours=24)

    report = ReportArtifactModel(
        id=report_id,
        audit_id=audit_id,
        format=format_clean,
        status="COMPLETED",
        safe_storage_key=storage_path,
        evidence_revision=EVIDENCE_REVISION if audit.evidence_status == "CURRENT_PIPELINE" else None,
        expires_at=expires_at,
        created_at=now
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    return report


def get_report_artifact(report_id: str, session_id: str, db: Session) -> tuple[ReportArtifactModel, str, str]:
    """Retrieve report artifact, checking session ownership and expiration. Returns (report, file_path, download_filename)."""
    report = db.query(ReportArtifactModel).filter(ReportArtifactModel.id == report_id).first()
    if not report:
        raise SecureScanException(
            code=ErrorCode.ERR_REPORT_NOT_FOUND,
            message=f"Report '{report_id}' not found.",
            status_code=404
        )

    audit = db.query(AuditModel).filter(AuditModel.id == report.audit_id).first()
    if not audit or audit.session_id != session_id:
        raise UnauthorizedSessionError("Unauthorized session access.")

    if not report.expires_at or datetime.utcnow() >= report.expires_at:
        raise SecureScanException(
            code=ErrorCode.ERR_REPORT_NOT_FOUND,
            message=f"Report '{report_id}' has expired.",
            status_code=404,
        )

    # Path traversal validation (Playbook §6)
    target_path = Path(report.safe_storage_key).resolve()
    base_storage = Path(REPORTS_STORAGE_DIR).resolve()
    try:
        target_path.relative_to(base_storage)
    except ValueError:
        raise SecureScanException(
            code=ErrorCode.ERR_REPORT_NOT_FOUND,
            message="Invalid or unsafe report artifact path.",
            status_code=403
        )

    if not target_path.exists() or not target_path.is_file():
        raise SecureScanException(
            code=ErrorCode.ERR_REPORT_NOT_FOUND,
            message="Report file artifact is missing or inaccessible.",
            status_code=404
        )

    repo = db.query(RepositoryModel).filter(RepositoryModel.id == audit.repository_id).first()
    repo_clean = "repo"
    sha_short = "sha"
    if repo:
        url = getattr(repo, "canonical_url", "") or getattr(repo, "github_url", "")
        if url:
            parts = url.rstrip("/").split("/")
            if len(parts) >= 2:
                repo_clean = f"{parts[-2]}_{parts[-1]}"
        commit_sha = audit.commit_sha or getattr(repo, "last_commit_sha", "")
        if commit_sha:
            sha_short = commit_sha[:8]


    safe_filename = f"securescan_audit_report_{repo_clean}_{sha_short}.{report.format}"
    if report.evidence_status == "REASSESSMENT_REQUIRED":
        safe_filename = f"historical_{safe_filename}"
    return report, str(target_path), safe_filename
