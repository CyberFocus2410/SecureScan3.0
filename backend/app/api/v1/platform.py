"""SecureScan 3.0 Unified Platform API v1 routes for WO-16 UI subsystems."""
from __future__ import annotations

from datetime import date, datetime, timezone
import json
from pathlib import Path
from typing import Any, Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.auth.session_deps import get_authenticated_principal, require_csrf_and_origin
from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission, ROLE_PERMISSION_CATALOG, RoleKey
from app.compliance.dpdp import MANDATORY_PENALTY_CAVEAT, evaluate_commencement_schedule
from app.compliance.policy_packs import load_dpdp_policy_pack, load_global_frameworks_pack
from app.core.assessment_execution import UNAVAILABLE_MESSAGE, execution_capabilities
from app.core.db import get_db
from app.execution.engine_registry import EngineRegistry
from app.gateway.decisions import ReleaseGateEvaluator
from app.gateway.exports import ExportFormat, render_release_export
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.evidence import CanonicalFindingModel
from app.models.models import AuditModel, RepositoryModel
from app.models.persistence import (
    MonitoringAlertModel,
    MonitoringEnrollmentModel,
    PlatformSettingModel,
    ReleaseGateDecisionModel,
    RemediationProposalModel,
    RiskScenarioModel,
    SwarmApprovalModel,
    SwarmTaskModel,
)
from app.models.platform import OrganizationMembershipModel, OrganizationModel, ProjectModel
from app.remediation.github_pr import RemediationCapabilities
from app.swarm.registry import load_agent_registry

router = APIRouter(prefix="/platform", tags=["Platform Subsystems"])

_ROOT_DIR = Path(__file__).resolve().parents[4]
_TOOLS_LOCK_PATH = _ROOT_DIR / "tools.lock"


def _authorize_project_read(
    principal: AuthenticatedPrincipal,
    db: Session,
    organization_id: str,
    project_id: str | None = None,
    permission: Permission = Permission.PROJECT_READ,
) -> None:
    try:
        # 1. Verify tenant/project scope membership & existence
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.PROJECT_READ if project_id else Permission.ORG_READ,
                organization_id=organization_id,
                project_id=project_id,
                resource_type="project" if project_id else "organization",
                resource_id=project_id or organization_id,
            ),
        )
        # 2. Verify operational permission (e.g. EVIDENCE_EXPORT) via ProjectMembership or Org Role catalog
        if permission not in (Permission.PROJECT_READ, Permission.ORG_READ):
            try:
                require_authorized(
                    db,
                    AuthorizationRequest(
                        principal=principal,
                        permission=permission,
                        organization_id=organization_id,
                        project_id=project_id,
                        resource_type="project" if project_id else "organization",
                        resource_id=project_id or organization_id,
                    ),
                )
            except AuthorizationDeniedError:
                org_mem = (
                    db.query(OrganizationMembershipModel)
                    .filter(
                        OrganizationMembershipModel.organization_id == organization_id,
                        OrganizationMembershipModel.user_id == principal.user_id,
                        OrganizationMembershipModel.status == "ACTIVE",
                    )
                    .first()
                )
                if org_mem is None or permission not in ROLE_PERMISSION_CATALOG.get(RoleKey(org_mem.role_key), frozenset()):
                    raise
    except AuthorizationDeniedError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")


class PlatformOverviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    execution_ready: bool
    unavailable_message: str
    capabilities: dict[str, str]
    engine_counts: dict[str, int]
    agent_count: int
    organization_count: int
    project_count: int
    repository_count: int
    audit_count: int
    canonical_finding_count: int
    live_github_writes: bool
    coverage_limitations: list[str]


class EngineSummaryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engine_id: str
    name: str
    category: str
    state: str
    pinned_tools: list[str] = Field(default_factory=list)
    tool_counts: dict[str, int] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


class EnginesResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active_count: int
    total_count: int
    engines: list[EngineSummaryItem]
    tools_lock_present: bool


class SwarmAgentItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str
    name: str
    subsystem: str
    role: str
    allowed_tools: list[str]
    max_delegation_ttl_seconds: int
    requires_human_approval: bool


class SwarmSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    total_agents: int
    kill_switch_supported: bool
    mock_model_ready: bool
    agents: list[SwarmAgentItem]
    persisted_tasks_count: int = 0
    persisted_approvals_count: int = 0
    persisted_tasks: list[dict[str, Any]] = Field(default_factory=list)


class AtlasGraphNodeItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_id: str
    node_type: str
    name: str
    source_file: Optional[str] = None


class AtlasGraphEdgeItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    edge_id: str
    source_node_id: str
    target_node_id: str
    relationship: str
    label: str
    source_file: str
    line_range: str
    extractor: str


class AtlasGraphResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    nodes: list[AtlasGraphNodeItem]
    edges: list[AtlasGraphEdgeItem]
    non_promotion_notice: str


class CanonicalEvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_id: str
    title: str
    category: str
    severity: str
    evidence_state: str
    validation_state: str
    engine_id: str
    engine_version: str
    digest: str
    file_path: Optional[str] = None


class CanonicalEvidenceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    items: list[CanonicalEvidenceItem]
    total: int


class ComplianceSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    as_of_date: str
    dpdp_pack_version: str
    dpdp_modules_count: int
    dpdp_controls_count: int
    commencement_phases: list[dict[str, Any]]
    frameworks: list[dict[str, Any]]
    penalty_caveat: str
    legal_disclaimer: str


class FinancialRiskSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engine_id: str
    model_methodology: str
    statutory_ceilings_separated: bool
    summation_prohibited: bool
    prediction_prohibited: bool
    statutory_ceilings: list[dict[str, Any]]
    disclaimer: str
    persisted_scenarios: list[dict[str, Any]] = Field(default_factory=list)


class ReleaseGateEvaluationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    decision: str
    averaging_prohibited: bool
    evaluated_findings: int
    missing_engines: list[str]
    coverage_limitations: list[str]
    gate_breakdown: list[dict[str, Any]]


class ExportGenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    format: Literal["sarif", "cyclonedx", "spdx", "json", "pdf"]


class ExportGenerateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: str
    filename: str
    sha256: str
    content_type: str
    content_preview: str


class RemediationApprovalItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approval_id: str
    finding_id: str
    proposer_agent_id: str
    status: str
    summary: str
    live_github_writes: bool


class RemediationApprovalsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    live_github_writes: bool
    items: list[RemediationApprovalItem]


class MonitoringTargetItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str
    target_uri: str
    categories: list[str]
    status: str


class MonitoringSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    categories_supported: list[str]
    enrolled_targets: list[MonitoringTargetItem]
    alerts_count: int
    unenrolled_touch_prohibited: bool


@router.get("/overview", response_model=PlatformOverviewResponse)
def get_platform_overview(
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> PlatformOverviewResponse:
    caps = execution_capabilities()
    reg = EngineRegistry()
    entries = reg.list_all()
    counts: dict[str, int] = {"unavailable": 0, "fixture_only": 0, "verified": 0, "active": 0}
    for e in entries:
        counts[e.state.value] = counts.get(e.state.value, 0) + 1

    org_ids = [
        m.organization_id
        for m in db.query(OrganizationMembershipModel)
        .filter(
            OrganizationMembershipModel.user_id == principal.user_id,
            OrganizationMembershipModel.status == "ACTIVE",
        )
        .all()
    ]
    proj_count = (
        db.query(ProjectModel).filter(ProjectModel.organization_id.in_(org_ids)).count()
        if org_ids
        else 0
    )
    repo_count = (
        db.query(RepositoryModel).filter(RepositoryModel.organization_id.in_(org_ids)).count()
        if org_ids
        else 0
    )
    audit_count = (
        db.query(AuditModel).filter(AuditModel.organization_id.in_(org_ids)).count()
        if org_ids
        else 0
    )
    finding_count = (
        db.query(CanonicalFindingModel)
        .filter(CanonicalFindingModel.organization_id.in_(org_ids))
        .count()
        if org_ids
        else 0
    )

    agents = load_agent_registry().list_all()
    return PlatformOverviewResponse(
        execution_ready=caps.get("static") == "AVAILABLE",
        unavailable_message=UNAVAILABLE_MESSAGE,
        capabilities=caps,
        engine_counts=counts,
        agent_count=len(agents),
        organization_count=len(org_ids),
        project_count=proj_count,
        repository_count=repo_count,
        audit_count=audit_count,
        canonical_finding_count=finding_count,
        live_github_writes=RemediationCapabilities().live_github_writes,
        coverage_limitations=[
            "Static/dynamic/DB execution capabilities remain UNAVAILABLE until human/prod isolation activation.",
            "Live GitHub PR writes are disabled by default (H-008/H-009).",
            "Automated scans do not establish legal compliance or replace penetration testing.",
        ],
    )


@router.get("/engines", response_model=EnginesResponse)
def get_platform_engines(
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
) -> EnginesResponse:
    reg = EngineRegistry()
    entries = reg.list_all()
    tools_by_engine: dict[str, list[str]] = {}
    lock_present = _TOOLS_LOCK_PATH.exists()
    if lock_present:
        try:
            lock_data = json.loads(_TOOLS_LOCK_PATH.read_text(encoding="utf-8"))
            for tname, meta in (lock_data.get("tools") or {}).items():
                eid = str(meta.get("engine_id", ""))
                if eid:
                    tools_by_engine.setdefault(eid, []).append(f"{tname}@{meta.get('version', 'pinned')}")
        except (OSError, json.JSONDecodeError) as exc:
            import logging
            logging.getLogger(__name__).warning("Failed to read tools.lock metadata: %s", exc)

    runtime_summary = reg.summarize_runtime_capabilities()
    items = [
        EngineSummaryItem(
            engine_id=e.engine_id,
            name=e.name,
            category=e.category,
            state=e.state.value,
            pinned_tools=sorted(tools_by_engine.get(e.engine_id, [])),
            tool_counts={
                k: int(v)
                for k, v in runtime_summary.get(e.engine_id, {}).items()
                if isinstance(v, int)
            },
            limitations=list(e.limitations),
        )
        for e in entries
    ]
    return EnginesResponse(
        active_count=sum(1 for e in items if e.state == "active"),
        total_count=len(items),
        engines=items,
        tools_lock_present=lock_present,
    )


@router.get("/swarm", response_model=SwarmSummaryResponse)
def get_platform_swarm(
    organization_id: Optional[str] = Query(default=None),
    project_id: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> SwarmSummaryResponse:
    tasks_count = 0
    approvals_count = 0
    persisted_tasks: list[dict[str, Any]] = []
    if organization_id and project_id:
        _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
        task_rows = (
            db.query(SwarmTaskModel)
            .filter(SwarmTaskModel.organization_id == organization_id, SwarmTaskModel.project_id == project_id)
            .order_by(SwarmTaskModel.created_at.desc())
            .limit(50)
            .all()
        )
        tasks_count = len(task_rows)
        persisted_tasks = [
            {
                "id": t.id,
                "agent_id": t.agent_id,
                "task_type": getattr(t, "task_type", "triage"),
                "status": t.status,
                "execution_mode": str(
                    (t.result_json or {}).get("execution_mode")
                    or (t.payload_json or {}).get("execution_mode")
                    or "deterministic_mock"
                ),
                "summary": str(
                    (t.result_json or {}).get("summary")
                    or getattr(t, "summary", None)
                    or getattr(t, "output_summary", None)
                    or ""
                )[:300],
                "created_at": t.created_at.isoformat() if t.created_at else None,
            }
            for t in task_rows
        ]
        approvals_count = (
            db.query(SwarmApprovalModel)
            .filter(SwarmApprovalModel.organization_id == organization_id, SwarmApprovalModel.project_id == project_id)
            .count()
        )
    agents = load_agent_registry().list_all()
    items = [
        SwarmAgentItem(
            agent_id=a.id,
            name=a.name,
            subsystem=a.model_class,
            role=a.responsibility,
            allowed_tools=list(a.permission_profile.allowed_tools),
            max_delegation_ttl_seconds=a.permission_profile.max_delegation_ttl_seconds,
            requires_human_approval=True,
        )
        for a in agents
    ]
    return SwarmSummaryResponse(
        total_agents=len(items),
        kill_switch_supported=True,
        mock_model_ready=True,
        agents=items,
        persisted_tasks_count=tasks_count,
        persisted_approvals_count=approvals_count,
        persisted_tasks=persisted_tasks,
    )


class SwarmProvidersResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    local_only_mode: bool = True
    silent_mock_fallback_allowed: bool = False
    providers: list[dict[str, Any]] = Field(default_factory=list)


class SwarmRunStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    assessment_id: str = Field(..., min_length=1)
    execution_mode: Literal["model_driven", "deterministic_fixture"] = "deterministic_fixture"
    provider: Optional[str] = None
    model_id: Optional[str] = None
    idempotency_key: Optional[str] = None


class SwarmRunsListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    total: int
    limit: int
    offset: int
    runs: list[dict[str, Any]] = Field(default_factory=list)


@router.get("/swarm/providers", response_model=SwarmProvidersResponse)
def get_swarm_providers(
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
) -> SwarmProvidersResponse:
    """Return authoritative WP-05 model provider readiness (never exposes raw API keys)."""
    _ = principal
    from app.swarm.llm import list_provider_readiness

    return SwarmProvidersResponse(
        local_only_mode=True,
        silent_mock_fallback_allowed=False,
        providers=[p.model_dump() for p in list_provider_readiness(probe_local=True)],
    )


@router.post("/swarm/runs", dependencies=[Depends(require_csrf_and_origin)])
def start_swarm_run(
    body: SwarmRunStartRequest,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Start a bounded, tenant-scoped WP-05 Swarm investigation run (explicit mode, no silent mock fallback)."""
    from app.swarm.context_memory import TenantContextAccessError
    from app.swarm.fencing import SwarmLeaseFencingError, default_worker_id
    from app.swarm.gateway import QuotaExceededSwarmError, ToolPermissionDeniedError
    from app.swarm.intelligence import plan_and_execute_swarm_run
    from app.swarm.llm import ProviderUnavailableError

    # WP-05A BLOCKER-02: Require PROJECT_READ (404 cross-tenant) AND ASSESSMENT_EXECUTE (403 read-only roles)
    _authorize_project_read(principal, db, body.organization_id, body.project_id, Permission.PROJECT_READ)
    try:
        return plan_and_execute_swarm_run(
            db,
            principal=principal,
            organization_id=body.organization_id,
            project_id=body.project_id,
            assessment_id=body.assessment_id,
            execution_mode=body.execution_mode,
            requested_provider=body.provider,
            requested_model=body.model_id,
            idempotency_key=body.idempotency_key,
            worker_id=default_worker_id(),
        )
    except ToolPermissionDeniedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except TenantContextAccessError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (SwarmLeaseFencingError, PermissionError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ProviderUnavailableError as exc:
        raise HTTPException(status_code=503, detail=f"{exc.error_class.value}: {exc}") from exc
    except QuotaExceededSwarmError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc


@router.get("/swarm/runs", response_model=SwarmRunsListResponse)
def list_swarm_runs(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    limit: int = Query(default=20, ge=1, le=50),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> SwarmRunsListResponse:
    """List persisted WP-05 Swarm runs scoped strictly to an authorized project."""
    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    q = (
        db.query(SwarmTaskModel)
        .filter(
            SwarmTaskModel.organization_id == organization_id,
            SwarmTaskModel.project_id == project_id,
            SwarmTaskModel.task_type == "swarm_run",
        )
        .order_by(SwarmTaskModel.created_at.desc())
    )
    total = q.count()
    rows = q.offset(offset).limit(limit).all()
    runs = [
        {
            "run_id": r.id,
            "status": r.status,
            "assessment_id": (r.payload_json or {}).get("assessment_id"),
            "execution_mode": (r.payload_json or {}).get("execution_mode", "deterministic_fixture"),
            "plan_source": (r.payload_json or {}).get("plan_source", "deterministic_rule"),
            "provider": (r.payload_json or {}).get("provider", "mock"),
            "model_id": (r.payload_json or {}).get("model_id", "deterministic-fixture-v1"),
            "tasks_count": len((r.result_json or {}).get("tasks") or (r.payload_json or {}).get("plan") or []),
            "verifications_count": len((r.result_json or {}).get("verifications") or []),
            "resource_usage": (r.result_json or {}).get("resource_usage") or {},
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
    return SwarmRunsListResponse(
        organization_id=organization_id,
        project_id=project_id,
        total=total,
        limit=limit,
        offset=offset,
        runs=runs,
    )


@router.get("/swarm/runs/{run_id}")
def get_swarm_run_detail(
    run_id: str,
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return validated plan, DAG tasks, observations, verification outcomes, tool activity, usage & report."""
    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    row = (
        db.query(SwarmTaskModel)
        .filter(
            SwarmTaskModel.id == run_id,
            SwarmTaskModel.organization_id == organization_id,
            SwarmTaskModel.project_id == project_id,
            SwarmTaskModel.task_type == "swarm_run",
        )
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Swarm run not found in authorized project scope.")
    return {
        "run_id": row.id,
        "status": row.status,
        "payload": row.payload_json or {},
        "result": row.result_json or {},
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.post("/swarm/runs/{run_id}/cancel", dependencies=[Depends(require_csrf_and_origin)])
def cancel_swarm_run_endpoint(
    run_id: str,
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Durably cancel a tenant-scoped Swarm run."""
    from app.swarm.gateway import ToolPermissionDeniedError
    from app.swarm.intelligence import cancel_swarm_run

    # WP-05A BLOCKER-02: Require PROJECT_READ (404 cross-tenant) AND ASSESSMENT_EXECUTE (403 read-only roles)
    _authorize_project_read(principal, db, organization_id, project_id, Permission.PROJECT_READ)
    try:
        return cancel_swarm_run(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            run_id=run_id,
        )
    except ToolPermissionDeniedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/atlas", response_model=AtlasGraphResponse)
def get_platform_atlas(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> AtlasGraphResponse:
    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    nodes = (
        db.query(AtlasNode)
        .filter(AtlasNode.organization_id == organization_id, AtlasNode.project_id == project_id)
        .limit(200)
        .all()
    )
    edges = (
        db.query(AtlasEdge)
        .filter(AtlasEdge.organization_id == organization_id, AtlasEdge.project_id == project_id)
        .limit(400)
        .all()
    )
    return AtlasGraphResponse(
        organization_id=organization_id,
        project_id=project_id,
        nodes=[
            AtlasGraphNodeItem(
                node_id=n.id,
                node_type=n.node_type,
                name=n.name,
                source_file=n.source_file,
            )
            for n in nodes
        ],
        edges=[
            AtlasGraphEdgeItem(
                edge_id=e.id,
                source_node_id=e.source_node_id,
                target_node_id=e.target_node_id,
                relationship=e.relation_type,
                label=e.label,
                source_file=e.source_file,
                line_range=e.line_range,
                extractor=e.extractor,
            )
            for e in edges
        ],
        non_promotion_notice="Inferred edges are never promoted to or displayed as observed facts.",
    )


@router.get("/atlas/summary")
def get_platform_atlas_summary(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    revision: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return bounded WP-06 Atlas summary, ontology version, available revisions, and limitations."""
    from app.atlas.intelligence import get_atlas_summary

    _authorize_project_read(principal, db, organization_id, project_id, Permission.PROJECT_READ)
    return get_atlas_summary(
        db, principal=principal, organization_id=organization_id, project_id=project_id, revision=revision
    )


@router.get("/atlas/nodes/{node_id}/neighborhood")
def get_platform_atlas_node_neighborhood(
    node_id: str,
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    depth: int = Query(default=1, ge=1, le=3),
    limit: int = Query(default=50, ge=1, le=100),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Expand bounded neighborhood around a validated tenant-scoped Atlas node."""
    from app.atlas.intelligence import get_node_neighborhood

    _authorize_project_read(principal, db, organization_id, project_id, Permission.PROJECT_READ)
    try:
        return get_node_neighborhood(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            node_id=node_id,
            depth=depth,
            limit=limit,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/atlas/risk-paths")
def get_platform_atlas_risk_paths(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    revision: Optional[str] = Query(default=None),
    max_depth: int = Query(default=5, ge=1, le=8),
    max_paths: int = Query(default=25, ge=1, le=50),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return bounded defensive POTENTIAL_PATH risk paths (never confirmed exploitation)."""
    from app.atlas.graph import AtlasGraphBudgets
    from app.atlas.intelligence import analyze_defensive_risk_paths

    _authorize_project_read(principal, db, organization_id, project_id, Permission.PROJECT_READ)
    return analyze_defensive_risk_paths(
        db,
        principal=principal,
        organization_id=organization_id,
        project_id=project_id,
        revision=revision,
        budgets=AtlasGraphBudgets(max_traversal_depth=max_depth, max_paths=max_paths),
    )


@router.get("/atlas/blast-radius")
def get_platform_atlas_blast_radius(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    target_node_key: str = Query(..., min_length=1),
    revision: Optional[str] = Query(default=None),
    max_depth: int = Query(default=4, ge=1, le=8),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return bounded upstream/downstream potential blast-radius impact from a target node."""
    from app.atlas.graph import AtlasGraphBudgets
    from app.atlas.intelligence import analyze_blast_radius

    _authorize_project_read(principal, db, organization_id, project_id, Permission.PROJECT_READ)
    try:
        return analyze_blast_radius(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            target_node_key=target_node_key,
            revision=revision,
            budgets=AtlasGraphBudgets(max_traversal_depth=max_depth),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/atlas/compare")
def get_platform_atlas_compare(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    base_revision: str = Query(..., min_length=1),
    target_revision: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Compare two immutable Atlas graph revisions within the same authorized project."""
    from app.atlas.intelligence import compare_revisions

    _authorize_project_read(principal, db, organization_id, project_id, Permission.PROJECT_READ)
    try:
        return compare_revisions(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            base_revision=base_revision,
            target_revision=target_revision,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/atlas/export")
def get_platform_atlas_export(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    revision: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Export machine-readable, tenant-scoped, secret-redacted Atlas intelligence report."""
    from app.atlas.intelligence import export_atlas_report

    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    return export_atlas_report(
        db, principal=principal, organization_id=organization_id, project_id=project_id, revision=revision
    )


@router.get("/evidence", response_model=CanonicalEvidenceResponse)
def get_platform_evidence(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> CanonicalEvidenceResponse:
    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    rows = (
        db.query(CanonicalFindingModel)
        .filter(
            CanonicalFindingModel.organization_id == organization_id,
            CanonicalFindingModel.project_id == project_id,
        )
        .limit(200)
        .all()
    )
    return CanonicalEvidenceResponse(
        organization_id=organization_id,
        project_id=project_id,
        items=[
            CanonicalEvidenceItem(
                finding_id=r.id,
                title=r.title,
                category=r.category,
                severity=r.severity,
                evidence_state=r.evidence_state,
                validation_state=r.validation_state,
                engine_id=r.engine_id,
                engine_version=r.engine_version,
                digest=r.raw_artifact_digest,
                file_path=r.file_path,
            )
            for r in rows
        ],
        total=len(rows),
    )


@router.get("/compliance", response_model=ComplianceSummaryResponse)
def get_platform_compliance(
    as_of: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
) -> ComplianceSummaryResponse:
    if as_of:
        try:
            target_date = date.fromisoformat(as_of)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid 'as_of' date; expected YYYY-MM-DD.") from exc
    else:
        target_date = datetime.now(timezone.utc).date()
    dpdp = load_dpdp_policy_pack()
    global_pack = load_global_frameworks_pack()
    schedule = evaluate_commencement_schedule(as_of_date=target_date, pack=dpdp)
    return ComplianceSummaryResponse(
        as_of_date=target_date.isoformat(),
        dpdp_pack_version=dpdp.version,
        dpdp_modules_count=len(dpdp.modules),
        dpdp_controls_count=len(dpdp.controls),
        commencement_phases=[
            {
                "phase_id": p.phase_id,
                "title": p.title,
                "effective_date": p.effective_date.isoformat(),
                "status": p.status.value,
                "citation": f"{p.source_citation.document} ({p.source_citation.version}, {p.source_citation.clause})",
                "source_url": p.source_citation.url,
                "verified_at": p.source_citation.verified_at,
                "verification_status": getattr(p.source_citation, "verification_status", "verified"),
            }
            for p in schedule.phases
        ],
        frameworks=[
            {
                "framework_id": fw.framework_id,
                "name": fw.name,
                "version": fw.version,
                "control_count": len(fw.controls),
                "authoritative_url": getattr(fw, "authoritative_url", ""),
                "verification_status": getattr(fw, "verification_status", "verified" if fw.framework_id == "CERT-IN" else "unverified - legal review required"),
            }
            for fw in global_pack.frameworks
        ],
        penalty_caveat="Statutory maxima are never summed or presented as predicted fines.",
        legal_disclaimer="Automated compliance checks require human legal counsel review (H-002..H-006) and do not constitute certification.",
    )


@router.get("/financial-risk", response_model=FinancialRiskSummaryResponse)
def get_platform_financial_risk(
    organization_id: Optional[str] = Query(default=None),
    project_id: Optional[str] = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> FinancialRiskSummaryResponse:
    scenarios: list[dict[str, Any]] = []
    if organization_id and project_id:
        _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
        rows = (
            db.query(RiskScenarioModel)
            .filter(RiskScenarioModel.organization_id == organization_id, RiskScenarioModel.project_id == project_id)
            .limit(100)
            .all()
        )
        scenarios = [
            {
                "scenario_id": r.id,
                "name": r.name,
                "engine_id": r.engine_id,
                "expected_annual_loss": r.expected_annual_loss,
                "p95_loss": r.p95_loss,
                "assumptions": r.assumptions_json,
            }
            for r in rows
        ]
    dpdp = load_dpdp_policy_pack()
    return FinancialRiskSummaryResponse(
        engine_id="E24",
        model_methodology="FAIR-inspired expected annual loss = frequency * loss magnitude (triangular Monte Carlo with explicit assumptions & uncertainty bounds)",
        statutory_ceilings_separated=True,
        summation_prohibited=True,
        prediction_prohibited=True,
        statutory_ceilings=[
            {
                "entry_id": str(getattr(p, "schedule_item", getattr(p, "entry_id", ""))),
                "description": str(getattr(p, "breach_description", getattr(p, "violation_category", getattr(p, "title", "")))),
                "max_penalty_inr_crore": getattr(p, "max_penalty_inr_crore", getattr(p, "ceiling_inr_crore", 0)),
                "section": str(getattr(p, "related_act_section", getattr(p, "dpdp_section", ""))),
            }
            for p in dpdp.statutory_penalties
        ],
        disclaimer=MANDATORY_PENALTY_CAVEAT,
        persisted_scenarios=scenarios,
    )


@router.get("/release-gates", response_model=ReleaseGateEvaluationResponse)
def get_platform_release_gates(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> ReleaseGateEvaluationResponse:
    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    persisted_decision = (
        db.query(ReleaseGateDecisionModel)
        .filter(
            ReleaseGateDecisionModel.organization_id == organization_id,
            ReleaseGateDecisionModel.project_id == project_id,
        )
        .order_by(ReleaseGateDecisionModel.created_at.desc())
        .first()
    )
    findings_count = (
        db.query(CanonicalFindingModel)
        .filter(
            CanonicalFindingModel.organization_id == organization_id,
            CanonicalFindingModel.project_id == project_id,
        )
        .count()
    )
    if persisted_decision is not None:
        return ReleaseGateEvaluationResponse(
            organization_id=organization_id,
            project_id=project_id,
            decision=persisted_decision.decision,
            averaging_prohibited=True,
            evaluated_findings=max(persisted_decision.evaluated_findings, findings_count),
            missing_engines=list(persisted_decision.missing_engines_json or []),
            coverage_limitations=list(persisted_decision.coverage_limitations_json or []),
            gate_breakdown=list(persisted_decision.gate_breakdown_json or []),
        )
    reg = EngineRegistry()
    missing = [e.engine_id for e in reg.list_all() if e.state.value != "active"]
    eval_res = ReleaseGateEvaluator.evaluate(
        organization_id=organization_id,
        project_id=project_id,
        scan_id=f"ui-{project_id}",
        findings=[],
        observations=[],
    )
    return ReleaseGateEvaluationResponse(
        organization_id=organization_id,
        project_id=project_id,
        decision=eval_res.decision.value,
        averaging_prohibited=True,
        evaluated_findings=findings_count,
        missing_engines=missing,
        coverage_limitations=list(eval_res.coverage_limitations),
        gate_breakdown=[g.model_dump(mode="json") for g in eval_res.gate_breakdown],
    )


@router.post("/exports", response_model=ExportGenerateResponse, dependencies=[Depends(require_csrf_and_origin)])
def generate_platform_export(
    payload: ExportGenerateRequest,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> ExportGenerateResponse:
    _authorize_project_read(
        principal,
        db,
        payload.organization_id,
        payload.project_id,
        Permission.EVIDENCE_EXPORT,
    )
    decision = ReleaseGateEvaluator.evaluate(
        organization_id=payload.organization_id,
        project_id=payload.project_id,
        scan_id=f"ui-{payload.project_id}",
        findings=[],
        observations=[],
    )
    reg = EngineRegistry()
    missing = [e.engine_id for e in reg.list_all() if e.state.value != "active"]
    findings_count = (
        db.query(CanonicalFindingModel)
        .filter(
            CanonicalFindingModel.organization_id == payload.organization_id,
            CanonicalFindingModel.project_id == payload.project_id,
        )
        .count()
    )
    db.add(
        ReleaseGateDecisionModel(
            organization_id=payload.organization_id,
            project_id=payload.project_id,
            scan_id=f"ui-{payload.project_id}",
            decision=decision.decision.value,
            evaluated_findings=findings_count,
            missing_engines_json=missing,
            gate_breakdown_json=[g.model_dump(mode="json") for g in decision.gate_breakdown],
            coverage_limitations_json=list(decision.coverage_limitations),
            decided_by_user_id=principal.user_id,
        )
    )
    db.commit()
    fmt = ExportFormat(payload.format)
    artifact = render_release_export(
        export_format=fmt,
        gate_result=decision,
        findings=[],
    )
    raw_bytes = artifact.content_bytes
    preview = (
        f"[PDF binary {len(raw_bytes)} bytes, header={raw_bytes[:8].decode('ascii', errors='ignore')}]"
        if fmt == ExportFormat.PDF
        else raw_bytes.decode("utf-8", errors="replace")[:4000]
    )
    return ExportGenerateResponse(
        format=fmt.value,
        filename=artifact.filename,
        sha256=artifact.sha256,
        content_type=artifact.media_type,
        content_preview=preview,
    )


@router.get("/remediation/approvals", response_model=RemediationApprovalsResponse)
def get_remediation_approvals(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> RemediationApprovalsResponse:
    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    rows = (
        db.query(RemediationProposalModel)
        .filter(
            RemediationProposalModel.organization_id == organization_id,
            RemediationProposalModel.project_id == project_id,
        )
        .order_by(RemediationProposalModel.created_at.desc())
        .limit(100)
        .all()
    )
    return RemediationApprovalsResponse(
        live_github_writes=RemediationCapabilities().live_github_writes,
        items=[
            RemediationApprovalItem(
                approval_id=r.id,
                finding_id=r.finding_id,
                proposer_agent_id=r.proposer_agent_id,
                status=r.status,
                summary=r.summary,
                live_github_writes=r.live_github_writes,
            )
            for r in rows
        ],
    )


@router.get("/monitoring", response_model=MonitoringSummaryResponse)
def get_monitoring_summary(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> MonitoringSummaryResponse:
    _authorize_project_read(principal, db, organization_id, project_id, Permission.EVIDENCE_READ)
    enrollments = (
        db.query(MonitoringEnrollmentModel)
        .filter(
            MonitoringEnrollmentModel.organization_id == organization_id,
            MonitoringEnrollmentModel.project_id == project_id,
        )
        .order_by(MonitoringEnrollmentModel.created_at.desc())
        .limit(100)
        .all()
    )
    alerts_count = (
        db.query(MonitoringAlertModel)
        .filter(
            MonitoringAlertModel.organization_id == organization_id,
            MonitoringAlertModel.project_id == project_id,
        )
        .count()
    )
    return MonitoringSummaryResponse(
        organization_id=organization_id,
        project_id=project_id,
        categories_supported=[
            "tls_cert_expiry",
            "dns_header_drift",
            "dependency_cve_advisory",
            "repo_branch_drift",
            "api_service_uptime_sla",
            "runtime_exception_log_spike",
            "compliance_posture_drift",
            "agent_budget_anomaly",
        ],
        enrolled_targets=[
            MonitoringTargetItem(
                target_id=e.id,
                target_uri=e.target_uri,
                categories=list(e.categories_json or []),
                status=e.status,
            )
            for e in enrollments
        ],
        alerts_count=alerts_count,
        unenrolled_touch_prohibited=True,
    )


class PlatformSettingUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    setting_key: str = Field(..., min_length=1, max_length=128)
    setting_value: dict[str, Any] = Field(default_factory=dict)


class PlatformSettingItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    setting_id: str
    setting_key: str
    setting_value: dict[str, Any]


class PlatformSettingsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str
    project_id: str
    settings: list[PlatformSettingItem]


@router.get("/settings", response_model=PlatformSettingsResponse)
def get_platform_settings(
    organization_id: str = Query(..., min_length=1),
    project_id: str = Query(..., min_length=1),
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PlatformSettingsResponse:
    _authorize_project_read(principal, db, organization_id, project_id, Permission.PROJECT_READ)
    rows = (
        db.query(PlatformSettingModel)
        .filter(
            PlatformSettingModel.organization_id == organization_id,
            PlatformSettingModel.project_id == project_id,
        )
        .order_by(PlatformSettingModel.setting_key.asc(), PlatformSettingModel.id)
        .offset(offset).limit(limit)
        .all()
    )
    return PlatformSettingsResponse(
        organization_id=organization_id,
        project_id=project_id,
        settings=[
            PlatformSettingItem(
                setting_id=r.id,
                setting_key=r.setting_key,
                setting_value=dict(r.setting_value_json or {}),
            )
            for r in rows
        ],
    )


@router.put("/settings", response_model=PlatformSettingItem, dependencies=[Depends(require_csrf_and_origin)])
def upsert_platform_setting(
    payload: PlatformSettingUpsertRequest,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
) -> PlatformSettingItem:
    _authorize_project_read(principal, db, payload.organization_id, payload.project_id, Permission.PROJECT_ADMIN)
    row = (
        db.query(PlatformSettingModel)
        .filter(
            PlatformSettingModel.organization_id == payload.organization_id,
            PlatformSettingModel.project_id == payload.project_id,
            PlatformSettingModel.setting_key == payload.setting_key,
        )
        .first()
    )
    if row is None:
        row = PlatformSettingModel(
            organization_id=payload.organization_id,
            project_id=payload.project_id,
            setting_key=payload.setting_key,
            setting_value_json=dict(payload.setting_value),
            updated_by_user_id=principal.user_id,
        )
        db.add(row)
    else:
        row.setting_value_json = dict(payload.setting_value)
        row.updated_by_user_id = principal.user_id
    db.commit()
    db.refresh(row)
    return PlatformSettingItem(
        setting_id=row.id,
        setting_key=row.setting_key,
        setting_value=dict(row.setting_value_json or {}),
    )


from app.api.v1.workspace_views import router as _workspace_views_router  # noqa: E402

router.include_router(_workspace_views_router)
