"""Tenant-scoped WP-03 workspace dashboard APIs (default-deny, bounded, paginated, redacted)."""
from __future__ import annotations

import hashlib
import time
from typing import Any, Optional
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import desc, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.session_deps import get_authenticated_principal, require_csrf_and_origin
from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission
from app.core.assessment_execution import active_isolation_backend, execution_capabilities
from app.core.db import get_db
from app.core.security import redact_text
from app.execution.engine_registry import EngineRegistry
from app.models.models import (
    AuditModel,
    EvidenceModel,
    FindingModel,
    RepositoryModel,
    SbomComponentModel,
    ScannerRunModel,
    TargetModel,
)
from app.models.platform import OrganizationMembershipModel, OrganizationModel, ProjectModel
from app.remediation.github_pr import RemediationCapabilities
from app.scanners.offline_intel import list_offline_intel_status
from app.scanners.tool_catalog import catalog_status
from app.services.platform_foundation import (
    FoundationConflictError,
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
)

router = APIRouter(prefix="/workspace", tags=["Workspace Dashboards"])


def _require_project_read(
    principal: AuthenticatedPrincipal,
    db: Session,
    organization_id: str,
    project_id: str,
) -> None:
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.PROJECT_READ,
                organization_id=organization_id,
                project_id=project_id,
                resource_type="project",
                resource_id=project_id,
            ),
        )
    except AuthorizationDeniedError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")


class BootstrapWorkspaceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    created: bool
    organization_id: str
    organization_name: str
    project_id: str
    project_name: str


class ApplicationRepoItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    canonical_url: str
    github_owner: str
    github_repo: str
    default_branch: str
    last_commit_sha: Optional[str] = None
    detected_languages: list[str] = Field(default_factory=list)
    detected_frameworks: list[str] = Field(default_factory=list)
    latest_audit_id: Optional[str] = None
    latest_audit_status: Optional[str] = None
    latest_audit_at: Optional[str] = None


class ApplicationTargetItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    url: str
    host: str
    verified: bool
    verification_method: Optional[str] = None
    created_at: Optional[str] = None


class WorkspaceApplicationsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    repositories: list[ApplicationRepoItem]
    targets: list[ApplicationTargetItem]
    capabilities: dict[str, str]


class ScannerRunSummaryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    scanner: str
    version: Optional[str] = None
    status: str
    duration_ms: int
    findings_count: int
    error_code: Optional[str] = None
    canonical_evidence_state: Optional[str] = None


class WorkspaceAssessmentItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    repository_id: Optional[str] = None
    repository_name: Optional[str] = None
    target_id: Optional[str] = None
    commit_sha: Optional[str] = None
    status: str
    current_stage: str
    intensity: str
    findings_count: int
    scanner_runs_count: int
    receipts_available: int
    created_at: Optional[str] = None
    completed_at: Optional[str] = None
    intensity_coverage: Optional[dict[str, Any]] = None
    scanner_runs: list[ScannerRunSummaryItem] = Field(default_factory=list)


class WorkspaceAssessmentsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    total: int
    limit: int
    offset: int
    items: list[WorkspaceAssessmentItem]


class WorkspaceFindingItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    audit_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    native_severity: Optional[str] = None
    confidence: Optional[str] = None
    priority: Optional[str] = None
    status: str
    file_path: str
    start_line: int
    end_line: int
    engine: Optional[str] = None
    tool: str
    tool_version: Optional[str] = None
    redacted_snippet: Optional[str] = None
    evidence_digest: Optional[str] = None
    source_revision: Optional[str] = None
    scanner_execution_ref: Optional[str] = None
    corroborating_evidence_count: int = 0
    cwe_ids: list[str] = Field(default_factory=list)
    owasp_refs: list[str] = Field(default_factory=list)
    how_to_fix: Optional[str] = None


class WorkspaceFindingsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    total: int
    limit: int
    offset: int
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    engine_counts: dict[str, int] = Field(default_factory=dict)
    items: list[WorkspaceFindingItem]


class SbomComponentItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    audit_id: str
    name: str
    version: str
    ecosystem: str
    license: Optional[str] = None
    purl: Optional[str] = None


class WorkspaceDependenciesResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    total_components: int
    components: list[SbomComponentItem]
    vulnerability_findings_count: int
    license_findings_count: int
    offline_intel: dict[str, Any]
    notice: str


class PerformanceTimingItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    audit_id: str
    scanner: str
    status: str
    duration_ms: int
    findings_count: int
    created_at: Optional[str] = None


class WorkspacePerformanceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    total_runs: int
    average_duration_ms: float
    max_duration_ms: int
    recent_runs: list[PerformanceTimingItem]
    restricted_engines: list[dict[str, Any]]
    scope_notice: str


class IntegrationItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    name: str
    category: str
    state: str
    details: str


class WorkspaceIntegrationsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    isolation_backend: str
    capabilities: dict[str, str]
    integrations: list[IntegrationItem]


def _has_project_read(
    principal: AuthenticatedPrincipal,
    db: Session,
    organization_id: str,
    project_id: str,
) -> bool:
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.PROJECT_READ,
                organization_id=organization_id,
                project_id=project_id,
                resource_type="project",
                resource_id=project_id,
            ),
            not_found_on_deny=True,
        )
        return True
    except AuthorizationDeniedError:
        return False


def _find_authorized_project(
    db: Session,
    principal: AuthenticatedPrincipal,
) -> tuple[OrganizationModel, ProjectModel] | None:
    """Return the first (org, project) for which the caller has effective PROJECT_READ
    under the centralized authorization policy. Never discloses unauthorized projects."""
    memberships = (
        db.query(OrganizationMembershipModel)
        .filter(
            OrganizationMembershipModel.user_id == principal.user_id,
            OrganizationMembershipModel.status.in_(["active", "ACTIVE"]),
        )
        .order_by(OrganizationMembershipModel.created_at.asc())
        .all()
    )
    for mem in memberships:
        org = (
            db.query(OrganizationModel)
            .filter(
                OrganizationModel.id == mem.organization_id,
                OrganizationModel.status.in_(["active", "ACTIVE"]),
            )
            .first()
        )
        if org is None:
            continue
        projects = (
            db.query(ProjectModel)
            .filter(ProjectModel.organization_id == org.id)
            .order_by(ProjectModel.created_at.asc())
            .all()
        )
        for proj in projects:
            if _has_project_read(principal, db, org.id, proj.id):
                return org, proj
    return None


def _find_owned_personal_org(
    db: Session,
    principal: AuthenticatedPrincipal,
) -> OrganizationModel | None:
    """Find an active personal organization authoritatively owned by principal.user_id."""
    return (
        db.query(OrganizationModel)
        .join(
            OrganizationMembershipModel,
            OrganizationMembershipModel.organization_id == OrganizationModel.id,
        )
        .filter(
            OrganizationModel.created_by_user_id == principal.user_id,
            OrganizationModel.status.in_(["active", "ACTIVE"]),
            OrganizationMembershipModel.user_id == principal.user_id,
            OrganizationMembershipModel.role_key == "org_owner",
            OrganizationMembershipModel.status.in_(["active", "ACTIVE"]),
            OrganizationModel.slug.like("personal-%"),
        )
        .order_by(OrganizationModel.created_at.asc())
        .first()
    )


def _compute_corroborating_evidence_count(evs: list[EvidenceModel]) -> int:
    """Compute deduplicated corroborating evidence count across additional EvidenceModel rows
    and embedded raw_data['corroborating_evidence'] entries without double-counting."""
    if not evs:
        return 0
    seen: set[tuple[str, str, str, int, str]] = set()
    primary = evs[0]
    primary_rd = primary.raw_data or {}
    primary_sig = (
        str(primary_rd.get("scanner") or primary_rd.get("tool") or primary.provenance or "").lower(),
        str(primary_rd.get("rule_id") or "").lower(),
        str(primary.path or ""),
        int(primary.start_line or 0),
        str(primary_rd.get("evidence_digest") or ""),
    )

    for extra_ev in evs[1:]:
        erd = extra_ev.raw_data or {}
        sig = (
            str(erd.get("scanner") or erd.get("tool") or extra_ev.provenance or "").lower(),
            str(erd.get("rule_id") or "").lower(),
            str(extra_ev.path or ""),
            int(extra_ev.start_line or 0),
            str(erd.get("evidence_digest") or ""),
        )
        if sig != primary_sig:
            seen.add(sig)

    for ev in evs:
        rd = ev.raw_data or {}
        embedded = rd.get("corroborating_evidence")
        if isinstance(embedded, list):
            for entry in embedded:
                if isinstance(entry, dict):
                    sig = (
                        str(entry.get("scanner") or entry.get("tool") or entry.get("provenance") or "").lower(),
                        str(entry.get("rule_id") or "").lower(),
                        str(entry.get("file_path") or entry.get("path") or ev.path or ""),
                        int(entry.get("start_line") or ev.start_line or 0),
                        str(entry.get("evidence_digest") or entry.get("digest") or ""),
                    )
                    if sig != primary_sig:
                        seen.add(sig)
    return len(seen)


@router.post("/bootstrap", response_model=BootstrapWorkspaceResponse)
def bootstrap_personal_workspace(
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    _csrf: None = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
) -> BootstrapWorkspaceResponse:
    """Idempotently return an authorized workspace or provision an isolated personal workspace.

    Security invariants (WP-03A):
    - Never returns a project without verified centralized PROJECT_READ authorization.
    - Never creates projects or grants elevated roles inside third-party organizations.
    - Never establishes personal ownership solely from a predictable slug.
    - Handles concurrent provisioning conflicts atomically without partial state or HTTP 500.
    - Never claims historical/legacy resources.
    """
    # 1. If the caller already has an authorized project under centralized RBAC, return it unchanged.
    existing = _find_authorized_project(db, principal)
    if existing is not None:
        org, proj = existing
        return BootstrapWorkspaceResponse(
            created=False,
            organization_id=org.id,
            organization_name=org.name,
            project_id=proj.id,
            project_name=proj.name,
        )

    # 2. If the caller already owns an isolated personal organization without a default project,
    #    atomically ensure its default project exists (never touching third-party orgs).
    owned_personal_org = _find_owned_personal_org(db, principal)
    if owned_personal_org is not None:
        try:
            with db.begin_nested():
                proj = create_project(
                    db,
                    organization_id=owned_personal_org.id,
                    name="Default Project",
                    slug="default-project",
                    created_by_user_id=principal.user_id,
                )
                add_project_membership(
                    db,
                    organization_id=owned_personal_org.id,
                    project_id=proj.id,
                    user_id=principal.user_id,
                    role_key="org_owner",
                    status="ACTIVE",
                )
            db.commit()
            return BootstrapWorkspaceResponse(
                created=True,
                organization_id=owned_personal_org.id,
                organization_name=owned_personal_org.name,
                project_id=proj.id,
                project_name=proj.name,
            )
        except (FoundationConflictError, IntegrityError):
            db.rollback()
            recovered = _find_authorized_project(db, principal)
            if recovered is not None:
                org, proj = recovered
                return BootstrapWorkspaceResponse(
                    created=False,
                    organization_id=org.id,
                    organization_name=org.name,
                    project_id=proj.id,
                    project_name=proj.name,
                )
            raise HTTPException(status_code=409, detail="Workspace provisioning conflict.")

    # 3. Provision a brand-new isolated personal organization + default project atomically.
    raw_label = (
        getattr(principal, "display_name", None)
        or getattr(principal, "email", None)
        or getattr(principal, "subject", None)
        or "Personal"
    )
    safe_label = str(raw_label).split("@")[0].strip()[:40] or "Personal"

    candidate_slugs = [
        f"personal-{principal.user_id.lower()}",
        f"personal-{hashlib.sha256(principal.user_id.encode('utf-8')).hexdigest()[:24]}",
        f"personal-{hashlib.sha256((principal.user_id + ':v2').encode('utf-8')).hexdigest()[:24]}",
    ]

    for slug_candidate in candidate_slugs:
        # Reject unrelated orgs occupying a colliding slug before attempting insert
        colliding = db.query(OrganizationModel).filter(OrganizationModel.slug == slug_candidate).first()
        if colliding is not None:
            if colliding.created_by_user_id != principal.user_id:
                continue
            recovered = _find_authorized_project(db, principal)
            if recovered is not None:
                org, proj = recovered
                return BootstrapWorkspaceResponse(
                    created=False,
                    organization_id=org.id,
                    organization_name=org.name,
                    project_id=proj.id,
                    project_name=proj.name,
                )

        try:
            with db.begin_nested():
                org = create_organization(
                    db,
                    name=f"{safe_label} Workspace",
                    slug=slug_candidate,
                    created_by_user_id=principal.user_id,
                )
                add_organization_membership(
                    db,
                    organization_id=org.id,
                    user_id=principal.user_id,
                    role_key="org_owner",
                    status="ACTIVE",
                )
                proj = create_project(
                    db,
                    organization_id=org.id,
                    name="Default Project",
                    slug="default-project",
                    created_by_user_id=principal.user_id,
                )
                add_project_membership(
                    db,
                    organization_id=org.id,
                    project_id=proj.id,
                    user_id=principal.user_id,
                    role_key="org_owner",
                    status="ACTIVE",
                )
            db.commit()
            return BootstrapWorkspaceResponse(
                created=True,
                organization_id=org.id,
                organization_name=org.name,
                project_id=proj.id,
                project_name=proj.name,
            )
        except (FoundationConflictError, IntegrityError):
            # Roll back so PostgreSQL READ COMMITTED / SQLite sees any concurrently committed row
            db.rollback()
            for _ in range(5):
                db.expire_all()
                recovered = _find_authorized_project(db, principal)
                if recovered is not None:
                    org, proj = recovered
                    return BootstrapWorkspaceResponse(
                        created=False,
                        organization_id=org.id,
                        organization_name=org.name,
                        project_id=proj.id,
                        project_name=proj.name,
                    )
                existing_slug_org = (
                    db.query(OrganizationModel).filter(OrganizationModel.slug == slug_candidate).first()
                )
                if existing_slug_org is not None and existing_slug_org.created_by_user_id != principal.user_id:
                    break
                time.sleep(0.02)

    raise HTTPException(status_code=409, detail="Unable to provision isolated personal workspace safely.")


@router.get("/applications", response_model=WorkspaceApplicationsResponse)
def get_workspace_applications(
    organization_id: str = Query(...),
    project_id: str = Query(...),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> WorkspaceApplicationsResponse:
    _require_project_read(principal, db, organization_id, project_id)
    repos = (
        db.query(RepositoryModel)
        .filter(
            RepositoryModel.organization_id == organization_id,
            RepositoryModel.project_id == project_id,
        )
        .order_by(desc(RepositoryModel.created_at))
        .limit(100)
        .all()
    )
    repo_ids = [r.id for r in repos]
    latest_audits: dict[str, AuditModel] = {}
    if repo_ids:
        audits = (
            db.query(AuditModel)
            .filter(
                AuditModel.organization_id == organization_id,
                AuditModel.project_id == project_id,
                AuditModel.repository_id.in_(repo_ids),
            )
            .order_by(desc(AuditModel.created_at))
            .all()
        )
        for a in audits:
            if a.repository_id and a.repository_id not in latest_audits:
                latest_audits[a.repository_id] = a

    targets = (
        db.query(TargetModel)
        .filter(
            TargetModel.organization_id == organization_id,
            TargetModel.project_id == project_id,
        )
        .order_by(desc(TargetModel.created_at))
        .limit(100)
        .all()
    )

    repo_items = []
    for r in repos:
        la = latest_audits.get(r.id)
        repo_items.append(
            ApplicationRepoItem(
                id=r.id,
                canonical_url=r.canonical_url,
                github_owner=r.github_owner,
                github_repo=r.github_repo,
                default_branch=r.default_branch,
                last_commit_sha=r.last_commit_sha,
                detected_languages=list(r.detected_languages or []),
                detected_frameworks=list(r.detected_frameworks or []),
                latest_audit_id=la.id if la else None,
                latest_audit_status=la.status if la else None,
                latest_audit_at=la.created_at.isoformat() if la and la.created_at else None,
            )
        )

    target_items = [
        ApplicationTargetItem(
            id=t.id,
            url=t.url,
            host=urlparse(t.url).hostname or t.url,
            verified=bool(t.verified),
            verification_method=getattr(t, "verification_method", None),
            created_at=t.created_at.isoformat() if t.created_at else None,
        )
        for t in targets
    ]
    return WorkspaceApplicationsResponse(
        organization_id=organization_id,
        project_id=project_id,
        repositories=repo_items,
        targets=target_items,
        capabilities=execution_capabilities(),
    )


@router.get("/assessments", response_model=WorkspaceAssessmentsResponse)
def get_workspace_assessments(
    organization_id: str = Query(...),
    project_id: str = Query(...),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    intensity: Optional[str] = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> WorkspaceAssessmentsResponse:
    _require_project_read(principal, db, organization_id, project_id)
    q = db.query(AuditModel).filter(
        AuditModel.organization_id == organization_id,
        AuditModel.project_id == project_id,
    )
    if status_filter:
        q = q.filter(AuditModel.status == status_filter.upper())
    total = q.count()
    audits = q.order_by(desc(AuditModel.created_at)).offset(offset).limit(limit).all()

    repo_ids = [a.repository_id for a in audits if a.repository_id]
    repo_map = (
        {
            r.id: f"{r.github_owner}/{r.github_repo}"
            for r in db.query(RepositoryModel).filter(RepositoryModel.id.in_(repo_ids)).all()
        }
        if repo_ids
        else {}
    )

    items: list[WorkspaceAssessmentItem] = []
    for a in audits:
        cov = a.coverage_json or {}
        a_intensity = str(cov.get("intensity") or "STANDARD").upper()
        if intensity and a_intensity != intensity.upper():
            continue
        f_count = db.query(func.count(FindingModel.id)).filter(FindingModel.audit_id == a.id).scalar() or 0
        runs = (
            db.query(ScannerRunModel)
            .filter(ScannerRunModel.audit_id == a.id)
            .order_by(ScannerRunModel.created_at.asc())
            .limit(100)
            .all()
        )
        run_items = [
            ScannerRunSummaryItem(
                id=r.id,
                scanner=r.scanner,
                version=r.version,
                status=r.status,
                duration_ms=int(r.duration_ms or 0),
                findings_count=int(r.findings_count or 0),
                error_code=r.error_code,
                canonical_evidence_state=(r.provenance or {}).get("canonical_evidence_state"),
            )
            for r in runs
        ]
        items.append(
            WorkspaceAssessmentItem(
                id=a.id,
                repository_id=a.repository_id,
                repository_name=repo_map.get(a.repository_id) if a.repository_id else None,
                target_id=a.target_id,
                commit_sha=a.commit_sha or cov.get("commit_sha"),
                status=a.status,
                current_stage=a.current_stage,
                intensity=a_intensity,
                findings_count=int(f_count),
                scanner_runs_count=len(run_items),
                receipts_available=sum(1 for r in run_items if r.status == "COMPLETED"),
                created_at=a.created_at.isoformat() if a.created_at else None,
                completed_at=a.completed_at.isoformat() if a.completed_at else None,
                intensity_coverage=cov.get("intensity_coverage"),
                scanner_runs=run_items,
            )
        )

    return WorkspaceAssessmentsResponse(
        organization_id=organization_id,
        project_id=project_id,
        total=total,
        limit=limit,
        offset=offset,
        items=items,
    )


@router.get("/findings", response_model=WorkspaceFindingsResponse)
def get_workspace_findings(
    organization_id: str = Query(...),
    project_id: str = Query(...),
    audit_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    tool: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> WorkspaceFindingsResponse:
    _require_project_read(principal, db, organization_id, project_id)
    audit_ids_q = db.query(AuditModel.id).filter(
        AuditModel.organization_id == organization_id,
        AuditModel.project_id == project_id,
    )
    if audit_id:
        audit_ids_q = audit_ids_q.filter(AuditModel.id == audit_id)
    scoped_audit_ids = [row[0] for row in audit_ids_q.all()]
    if not scoped_audit_ids:
        return WorkspaceFindingsResponse(
            organization_id=organization_id,
            project_id=project_id,
            total=0,
            limit=limit,
            offset=offset,
            severity_counts={},
            category_counts={},
            engine_counts={},
            items=[],
        )

    q = db.query(FindingModel).filter(FindingModel.audit_id.in_(scoped_audit_ids))
    if severity:
        q = q.filter(FindingModel.severity == severity.upper())
    if category:
        cats = [c.strip().lower() for c in category.split(",") if c.strip()]
        if len(cats) == 1:
            q = q.filter(func.lower(FindingModel.category) == cats[0])
        elif cats:
            q = q.filter(func.lower(FindingModel.category).in_(cats))
    if tool:
        q = q.filter(func.lower(FindingModel.tool) == tool.strip().lower())
    if search:
        pat = f"%{search.strip()}%"
        q = q.filter(
            (FindingModel.title.ilike(pat))
            | (FindingModel.rule_id.ilike(pat))
            | (FindingModel.file_path.ilike(pat))
        )

    all_matching = q.all()
    sev_counts: dict[str, int] = {}
    cat_counts: dict[str, int] = {}
    eng_counts: dict[str, int] = {}
    for fm in all_matching:
        sev_counts[fm.severity] = sev_counts.get(fm.severity, 0) + 1
        cat_counts[fm.category] = cat_counts.get(fm.category, 0) + 1
        eng_key = str(getattr(fm, "engine", None) or "E06")
        eng_counts[eng_key] = eng_counts.get(eng_key, 0) + 1

    page_rows = all_matching[offset : offset + limit]
    f_ids = [f.id for f in page_rows]
    ev_by_finding: dict[str, list[EvidenceModel]] = {}
    if f_ids:
        for ev in db.query(EvidenceModel).filter(EvidenceModel.finding_id.in_(f_ids)).all():
            ev_by_finding.setdefault(ev.finding_id, []).append(ev)

    items: list[WorkspaceFindingItem] = []
    for f in page_rows:
        evs = ev_by_finding.get(f.id, [])
        primary_rd = (evs[0].raw_data or {}) if evs else {}
        items.append(
            WorkspaceFindingItem(
                id=f.id,
                audit_id=f.audit_id,
                rule_id=f.rule_id,
                title=redact_text(f.plain_title or f.title or ""),
                category=f.category,
                severity=f.severity,
                native_severity=primary_rd.get("native_severity") or f.severity,
                confidence=f.confidence,
                priority=f.priority,
                status=getattr(f, "status", "open") or "open",
                file_path=f.file_path,
                start_line=int(f.start_line or 1),
                end_line=int(f.end_line or 1),
                engine=getattr(f, "engine", None) or primary_rd.get("engine_id"),
                tool=getattr(f, "tool", None) or f.scanner_name,
                tool_version=getattr(f, "tool_version", None) or f.scanner_version,
                redacted_snippet=redact_text(f.redacted_snippet or (evs[0].redacted_excerpt if evs else "") or ""),
                evidence_digest=primary_rd.get("evidence_digest"),
                source_revision=primary_rd.get("source_revision"),
                scanner_execution_ref=primary_rd.get("scanner_execution_ref"),
                corroborating_evidence_count=_compute_corroborating_evidence_count(evs),
                cwe_ids=list(f.cwe_ids or []),
                owasp_refs=list(f.owasp_refs or []),
                how_to_fix=redact_text(f.how_to_fix or f.technical_fix or ""),
            )
        )

    return WorkspaceFindingsResponse(
        organization_id=organization_id,
        project_id=project_id,
        total=len(all_matching),
        limit=limit,
        offset=offset,
        severity_counts=sev_counts,
        category_counts=cat_counts,
        engine_counts=eng_counts,
        items=items,
    )


@router.get("/dependencies", response_model=WorkspaceDependenciesResponse)
def get_workspace_dependencies(
    organization_id: str = Query(...),
    project_id: str = Query(...),
    audit_id: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> WorkspaceDependenciesResponse:
    _require_project_read(principal, db, organization_id, project_id)
    aq = db.query(AuditModel.id).filter(
        AuditModel.organization_id == organization_id,
        AuditModel.project_id == project_id,
    )
    if audit_id:
        aq = aq.filter(AuditModel.id == audit_id)
    a_ids = [r[0] for r in aq.all()]

    comps = (
        db.query(SbomComponentModel)
        .filter(SbomComponentModel.audit_id.in_(a_ids))
        .limit(200)
        .all()
        if a_ids
        else []
    )
    vuln_count = (
        db.query(func.count(FindingModel.id))
        .filter(
            FindingModel.audit_id.in_(a_ids),
            func.lower(FindingModel.category).in_(["sca", "dependency", "supply_chain"]),
        )
        .scalar()
        if a_ids
        else 0
    ) or 0
    lic_count = (
        db.query(func.count(FindingModel.id))
        .filter(
            FindingModel.audit_id.in_(a_ids),
            (FindingModel.rule_id.ilike("%license%")) | (FindingModel.rule_id.ilike("%scancode%")),
        )
        .scalar()
        if a_ids
        else 0
    ) or 0

    return WorkspaceDependenciesResponse(
        organization_id=organization_id,
        project_id=project_id,
        total_components=len(comps),
        components=[
            SbomComponentItem(
                id=c.id,
                audit_id=c.audit_id,
                name=c.name,
                version=c.version,
                ecosystem=c.ecosystem,
                license=c.license,
                purl=c.purl,
            )
            for c in comps
        ],
        vulnerability_findings_count=int(vuln_count),
        license_findings_count=int(lic_count),
        offline_intel=list_offline_intel_status(),
        notice=(
            "SBOM component inventory is distinct from CVE verification. Offline SCA tools require "
            "verified advisory snapshots (CONFIGURATION_REQUIRED when absent)."
        ),
    )


@router.get("/performance", response_model=WorkspacePerformanceResponse)
def get_workspace_performance(
    organization_id: str = Query(...),
    project_id: str = Query(...),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> WorkspacePerformanceResponse:
    _require_project_read(principal, db, organization_id, project_id)
    a_ids = [
        r[0]
        for r in db.query(AuditModel.id)
        .filter(
            AuditModel.organization_id == organization_id,
            AuditModel.project_id == project_id,
        )
        .all()
    ]
    runs = (
        db.query(ScannerRunModel)
        .filter(ScannerRunModel.audit_id.in_(a_ids))
        .order_by(desc(ScannerRunModel.created_at))
        .limit(100)
        .all()
        if a_ids
        else []
    )
    durations = [int(r.duration_ms or 0) for r in runs]
    avg_ms = round(sum(durations) / len(durations), 1) if durations else 0.0
    max_ms = max(durations) if durations else 0

    reg = EngineRegistry()
    restricted = [
        {
            "engine_id": e.engine_id,
            "name": e.name,
            "state": e.state.value,
            "limitations": list(e.limitations),
        }
        for e in reg.list_all()
        if e.engine_id in ("E17", "E18", "E19", "E20", "E21")
    ]

    return WorkspacePerformanceResponse(
        organization_id=organization_id,
        project_id=project_id,
        total_runs=len(runs),
        average_duration_ms=avg_ms,
        max_duration_ms=max_ms,
        recent_runs=[
            PerformanceTimingItem(
                audit_id=r.audit_id,
                scanner=r.scanner,
                status=r.status,
                duration_ms=int(r.duration_ms or 0),
                findings_count=int(r.findings_count or 0),
                created_at=r.created_at.isoformat() if r.created_at else None,
            )
            for r in runs[:40]
        ],
        restricted_engines=restricted,
        scope_notice=(
            "Metrics above measure SecureScan scanner execution duration only — NOT customer "
            "application Core Web Vitals, response latency, or load capacity (E17-E21 remain UNAVAILABLE)."
        ),
    )


@router.get("/integrations", response_model=WorkspaceIntegrationsResponse)
def get_workspace_integrations(
    organization_id: str = Query(...),
    project_id: str = Query(...),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> WorkspaceIntegrationsResponse:
    _require_project_read(principal, db, organization_id, project_id)
    from app.auth.providers import list_public_providers
    from app.core.config import settings

    items: list[IntegrationItem] = []
    for p in list_public_providers(settings):
        pid = getattr(p, "provider_id", None) or getattr(p, "id", "oidc")
        pname = getattr(p, "display_name", None) or getattr(p, "label", pid)
        penabled = bool(getattr(p, "enabled", False))
        items.append(
            IntegrationItem(
                id=f"auth:{pid}",
                name=f"Auth Provider: {pname}",
                category="authentication",
                state="CONNECTED" if penabled else "CREDENTIALS_REQUIRED",
                details="Enabled via operator OIDC/OAuth configuration." if penabled else "Provider credentials not configured.",
            )
        )

    rem_caps = RemediationCapabilities()
    items.append(
        IntegrationItem(
            id="github:pr-writes",
            name="GitHub Pull Request Writes",
            category="github",
            state="CONNECTED" if rem_caps.live_github_writes else "RESTRICTED",
            details="Disabled by default (H-008/H-009) until GitHub App credentials and human authorization.",
        )
    )

    intel = list_offline_intel_status()
    avail_intel = sum(1 for v in intel.values() if v.get("status") in ("AVAILABLE", "STALE"))
    items.append(
        IntegrationItem(
            id="intel:offline-snapshots",
            name="Offline Vulnerability Intelligence Snapshots",
            category="vulnerability_data",
            state="CONNECTED" if avail_intel == len(intel) else "INFRASTRUCTURE_REQUIRED",
            details=f"{avail_intel}/{len(intel)} approved offline advisory datasets verified locally (H-014).",
        )
    )

    cat = catalog_status()
    for tool in cat.get("tools", []):
        if tool.get("mode") == "credentialed":
            cap = str(tool.get("capability_state") or "CREDENTIALS_REQUIRED")
            items.append(
                IntegrationItem(
                    id=f"connector:{tool['id']}",
                    name=str(tool["display_name"]),
                    category=str(tool["category"]),
                    state="CREDENTIALS_REQUIRED" if cap == "CREDENTIALS_REQUIRED" else ("INFRASTRUCTURE_REQUIRED" if cap == "BLOCKED" else "CONFIGURED_UNVERIFIED"),
                    details=str(tool.get("reason") or ""),
                )
            )

    return WorkspaceIntegrationsResponse(
        organization_id=organization_id,
        project_id=project_id,
        isolation_backend=active_isolation_backend() or "unavailable",
        capabilities=execution_capabilities(),
        integrations=items,
    )


class WorkspaceEngineeringResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    capabilities: dict[str, dict[str, Any]]
    language_support_matrix: list[dict[str, Any]]
    latest_assessment_id: Optional[str] = None
    latest_engineering: Optional[dict[str, Any]] = None
    security_pass_implied: bool = False
    notice: str


@router.get("/engineering", response_model=WorkspaceEngineeringResponse)
def get_workspace_engineering(
    organization_id: str = Query(...),
    project_id: str = Query(...),
    audit_id: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> WorkspaceEngineeringResponse:
    """Return WP-04 Engineering Assurance capabilities (E02-E05), 10-language support matrix,
    and latest persisted engineering assessment summary for the authorized project."""
    _require_project_read(principal, db, organization_id, project_id)
    from app.engineering.discovery import LANGUAGE_SUPPORT_MATRIX
    from app.execution.app_isolation import engineering_capabilities

    aq = db.query(AuditModel).filter(
        AuditModel.organization_id == organization_id,
        AuditModel.project_id == project_id,
    )
    if audit_id:
        aq = aq.filter(AuditModel.id == audit_id)
    latest_audit = aq.order_by(desc(AuditModel.created_at)).first()
    latest_eng = None
    latest_id = None
    if latest_audit is not None:
        latest_id = latest_audit.id
        cov = latest_audit.coverage_json or {}
        if isinstance(cov.get("engineering"), dict):
            latest_eng = cov["engineering"]

    return WorkspaceEngineeringResponse(
        organization_id=organization_id,
        project_id=project_id,
        capabilities=engineering_capabilities(),
        language_support_matrix=LANGUAGE_SUPPORT_MATRIX,
        latest_assessment_id=latest_id,
        latest_engineering=latest_eng,
        security_pass_implied=False,
        notice=(
            "E02 Code Quality operates offline in WP-01 Docker isolation. "
            "E03-E05 arbitrary application execution remains fail-closed (IMPLEMENTED_RESTRICTED) "
            "until a dedicated microVM runtime (Firecracker/gVisor/Kata) and verified offline dependency cache are provisioned. "
            "Build or test success never implies a cybersecurity Pass."
        ),
    )
