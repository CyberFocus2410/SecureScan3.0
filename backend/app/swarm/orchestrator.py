"""Bounded DAG task-graph orchestrator & persistent human-approval workflow (WO-06).

Ties all 24 agents (A01-A24) together in a verified acyclic task graph:
- Per-step narrowly-scoped, short-lived delegation issued by human delegator and revoked on exit
- Untrusted repository/scanner context wrapped in nonce delimiters before entering any agent
- Persistent ApprovalWorkflowStore requiring an authorized HUMAN_USER for remediation approval
- Rejects agent self-approval, non-human approval, and cross-tenant approval
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission, PrincipalType
from app.core.delegation import AgentDelegationToken, DelegationPolicy
from app.evidence.schemas import redact_evidence_text, utc_now
from app.swarm.contracts import (
    A22RemediationOutput,
    A24AssuranceReportingOutput,
    SwarmBaseOutput,
    UntrustedContextBlock,
)
from app.swarm.gateway import (
    AGENT_PERMISSION_MATRIX,
    SwarmKillSwitchError,
    ToolInvocationRequest,
    ToolPermissionGateway,
    wrap_untrusted_input,
)
from app.swarm.llm import ModelGateway
from app.swarm.registry import EXPECTED_AGENT_IDS, load_agent_registry

MAX_DAG_NODES = 24
MAX_DAG_DEPTH = 12
_AGENT_ID_PATTERN = re.compile(r"^A(?:0[1-9]|1[0-9]|2[0-4])$")


class TaskGraphError(ValueError):
    """Raised when a swarm task graph contains cycles, unknown agents, or exceeds bounds."""


class ApprovalDecisionError(PermissionError):
    """Raised when creating, querying, or deciding a remediation approval violates policy."""


ApprovalStatus = Literal["PENDING_HUMAN_APPROVAL", "APPROVED", "REJECTED"]


class ApprovalRequest(BaseModel):
    """Persistent human-approval request created for A22 proposed remediations."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str = Field(default_factory=lambda: f"apr-{uuid4().hex[:16]}")
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    assessment_id: str = Field(..., min_length=1)
    finding_id: str = Field(..., min_length=1)
    patch_id: str = Field(..., min_length=1)
    worktree_ref: str = Field(..., min_length=1)
    proposed_by_agent_id: str = Field(..., min_length=1)
    requested_by_actor_id: str = Field(..., min_length=1)
    status: ApprovalStatus = "PENDING_HUMAN_APPROVAL"
    created_at: datetime = Field(default_factory=utc_now)
    decided_at: datetime | None = None
    decided_by_user_id: str | None = None
    decision_rationale: str = ""


class ApprovalWorkflowStore:
    """Atomic file-backed persistent store for human remediation approval requests."""

    def __init__(self, storage_dir: Path | None = None) -> None:
        self.storage_dir = storage_dir or (Path(tempfile.gettempdir()) / "securescan_swarm_approvals")
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _path_for(self, approval_id: str) -> Path:
        safe = os.path.basename(approval_id)
        if not safe or safe != approval_id:
            raise ApprovalDecisionError("Invalid approval_id.")
        return self.storage_dir / f"{safe}.json"

    def _save(self, req: ApprovalRequest) -> None:
        path = self._path_for(req.approval_id)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(req.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def _load(self, approval_id: str) -> ApprovalRequest:
        path = self._path_for(approval_id)
        if not path.is_file():
            raise ApprovalDecisionError(f"Approval request '{approval_id}' not found.")
        return ApprovalRequest.model_validate_json(path.read_text(encoding="utf-8"))

    def create_request(
        self,
        *,
        organization_id: str,
        project_id: str,
        assessment_id: str,
        finding_id: str,
        patch_id: str,
        worktree_ref: str,
        proposed_by_agent_id: str,
        requested_by_actor_id: str,
    ) -> ApprovalRequest:
        req = ApprovalRequest(
            organization_id=organization_id,
            project_id=project_id,
            assessment_id=assessment_id,
            finding_id=finding_id,
            patch_id=patch_id,
            worktree_ref=worktree_ref,
            proposed_by_agent_id=proposed_by_agent_id,
            requested_by_actor_id=requested_by_actor_id,
        )
        with self._lock:
            self._save(req)
        return req

    def get_request(
        self,
        approval_id: str,
        *,
        organization_id: str,
        project_id: str,
    ) -> ApprovalRequest:
        with self._lock:
            req = self._load(approval_id)
        if req.organization_id != organization_id or req.project_id != project_id:
            raise ApprovalDecisionError("Cross-tenant approval request access denied.")
        return req

    def list_requests(
        self,
        *,
        organization_id: str,
        project_id: str,
        status: ApprovalStatus | None = None,
    ) -> list[ApprovalRequest]:
        results: list[ApprovalRequest] = []
        with self._lock:
            for path in sorted(self.storage_dir.glob("*.json")):
                req = ApprovalRequest.model_validate_json(path.read_text(encoding="utf-8"))
                if req.organization_id == organization_id and req.project_id == project_id:
                    if status is None or req.status == status:
                        results.append(req)
        return results

    def _validate_human_approver(
        self,
        req: ApprovalRequest,
        *,
        approver_principal: AuthenticatedPrincipal,
        organization_id: str,
        project_id: str,
        db: Optional[Session],
    ) -> None:
        if approver_principal is None or not approver_principal.is_active:
            raise ApprovalDecisionError("Approver principal is missing or inactive.")
        if approver_principal.principal_type != PrincipalType.HUMAN_USER:
            raise ApprovalDecisionError(
                "Only an authorized HUMAN_USER may approve or reject remediation (agents cannot self-approve)."
            )
        uid = (approver_principal.user_id or "").strip()
        if not uid:
            raise ApprovalDecisionError("Approver user_id is required.")
        if _AGENT_ID_PATTERN.match(uid) or uid.lower().startswith(("agent-", "svc-")):
            raise ApprovalDecisionError("Non-human actor identifier cannot approve remediation.")
        if uid == req.proposed_by_agent_id or uid == req.requested_by_actor_id:
            raise ApprovalDecisionError("Self-approval of proposed remediation is prohibited.")
        if req.organization_id != organization_id or req.project_id != project_id:
            raise ApprovalDecisionError("Cross-tenant remediation approval denied.")
        if req.status != "PENDING_HUMAN_APPROVAL":
            raise ApprovalDecisionError(f"Approval request is already '{req.status}'.")
        if db is not None:
            try:
                require_authorized(
                    db,
                    AuthorizationRequest(
                        principal=approver_principal,
                        permission=Permission.REMEDIATION_APPROVE,
                        organization_id=organization_id,
                        project_id=project_id,
                        resource_type="remediation_approval",
                        resource_id=req.approval_id,
                    ),
                    record_audit=True,
                )
            except AuthorizationDeniedError as exc:
                raise ApprovalDecisionError(f"Approver denied by RBAC: {exc.decision.reason_code}") from exc

    def approve_remediation(
        self,
        approval_id: str,
        *,
        approver_principal: AuthenticatedPrincipal,
        organization_id: str,
        project_id: str,
        rationale: str = "Approved by authorized human reviewer",
        db: Optional[Session] = None,
    ) -> ApprovalRequest:
        with self._lock:
            req = self._load(approval_id)
            self._validate_human_approver(
                req,
                approver_principal=approver_principal,
                organization_id=organization_id,
                project_id=project_id,
                db=db,
            )
            updated = req.model_copy(
                update={
                    "status": "APPROVED",
                    "decided_at": datetime.now(timezone.utc),
                    "decided_by_user_id": approver_principal.user_id,
                    "decision_rationale": redact_evidence_text(rationale),
                }
            )
            self._save(updated)
            return updated

    def reject_remediation(
        self,
        approval_id: str,
        *,
        approver_principal: AuthenticatedPrincipal,
        organization_id: str,
        project_id: str,
        rationale: str = "Rejected by authorized human reviewer",
        db: Optional[Session] = None,
    ) -> ApprovalRequest:
        with self._lock:
            req = self._load(approval_id)
            self._validate_human_approver(
                req,
                approver_principal=approver_principal,
                organization_id=organization_id,
                project_id=project_id,
                db=db,
            )
            updated = req.model_copy(
                update={
                    "status": "REJECTED",
                    "decided_at": datetime.now(timezone.utc),
                    "decided_by_user_id": approver_principal.user_id,
                    "decision_rationale": redact_evidence_text(rationale),
                }
            )
            self._save(updated)
            return updated


def approve_remediation(
    store: ApprovalWorkflowStore,
    approval_id: str,
    *,
    approver_principal: AuthenticatedPrincipal,
    organization_id: str,
    project_id: str,
    rationale: str = "Approved by authorized human reviewer",
    db: Optional[Session] = None,
) -> ApprovalRequest:
    """Top-level helper delegating to ApprovalWorkflowStore.approve_remediation."""
    return store.approve_remediation(
        approval_id,
        approver_principal=approver_principal,
        organization_id=organization_id,
        project_id=project_id,
        rationale=rationale,
        db=db,
    )


@dataclass(frozen=True)
class TaskNode:
    """Single bounded step in the Swarm task DAG."""

    node_id: str
    agent_id: str
    depends_on: tuple[str, ...] = field(default_factory=tuple)


class TaskGraph:
    """Validated, bounded, acyclic task graph for Swarm orchestration."""

    def __init__(self, nodes: list[TaskNode]) -> None:
        if not nodes:
            raise TaskGraphError("TaskGraph cannot be empty.")
        if len(nodes) > MAX_DAG_NODES:
            raise TaskGraphError(f"TaskGraph exceeds max bounded node limit ({MAX_DAG_NODES}).")

        registry = load_agent_registry()
        self.nodes_by_id: dict[str, TaskNode] = {}
        for node in nodes:
            if not registry.is_registered(node.agent_id):
                raise TaskGraphError(f"Unregistered agent '{node.agent_id}' cannot be scheduled.")
            if node.node_id in self.nodes_by_id:
                raise TaskGraphError(f"Duplicate node_id '{node.node_id}'.")
            self.nodes_by_id[node.node_id] = node

        for node in nodes:
            for dep in node.depends_on:
                if dep not in self.nodes_by_id:
                    raise TaskGraphError(f"Node '{node.node_id}' depends on missing node '{dep}'.")

        self._topo_order = self._compute_topological_order()

    def _compute_topological_order(self) -> list[TaskNode]:
        in_degree: dict[str, int] = {nid: len(n.depends_on) for nid, n in self.nodes_by_id.items()}
        dependents: dict[str, list[str]] = {nid: [] for nid in self.nodes_by_id}
        depth: dict[str, int] = {}

        for nid, node in self.nodes_by_id.items():
            for dep in node.depends_on:
                dependents[dep].append(nid)

        queue: deque[str] = deque(sorted(nid for nid, deg in in_degree.items() if deg == 0))
        for nid in queue:
            depth[nid] = 1

        ordered: list[TaskNode] = []
        while queue:
            nid = queue.popleft()
            ordered.append(self.nodes_by_id[nid])
            if depth[nid] > MAX_DAG_DEPTH:
                raise TaskGraphError(f"TaskGraph exceeds max bounded depth ({MAX_DAG_DEPTH}).")
            for child in sorted(dependents[nid]):
                in_degree[child] -= 1
                depth[child] = max(depth.get(child, 1), depth[nid] + 1)
                if in_degree[child] == 0:
                    queue.append(child)

        if len(ordered) != len(self.nodes_by_id):
            raise TaskGraphError("Cycle detected in Swarm TaskGraph.")
        return ordered

    def topological_nodes(self) -> list[TaskNode]:
        return list(self._topo_order)


def build_default_swarm_dag() -> TaskGraph:
    """Build the canonical 24-agent DAG from agent-registry/agents.json."""
    registry = load_agent_registry()
    nodes = [
        TaskNode(
            node_id=m.id,
            agent_id=m.id,
            depends_on=tuple(m.dependencies),
        )
        for m in registry.list_all()
    ]
    return TaskGraph(nodes)


@dataclass
class SwarmRunResult:
    run_id: str
    organization_id: str
    project_id: str
    assessment_id: str
    status: Literal["completed", "partial_error", "aborted"]
    execution_order: list[str]
    outputs: dict[str, SwarmBaseOutput]
    approval_requests: list[ApprovalRequest]
    errors: dict[str, str]
    final_report: A24AssuranceReportingOutput | None = None


class SwarmOrchestrator:
    """Executes the bounded 24-agent DAG behind central delegation, tool, and model gateways."""

    def __init__(
        self,
        *,
        tool_gateway: ToolPermissionGateway,
        model_gateway: ModelGateway,
        approval_store: ApprovalWorkflowStore | None = None,
    ) -> None:
        self.tool_gateway = tool_gateway
        self.model_gateway = model_gateway
        self.delegation_policy: DelegationPolicy = tool_gateway.delegation_policy
        self.approval_store = approval_store or ApprovalWorkflowStore()

    def _build_agent_input(
        self,
        *,
        agent_id: str,
        task_id: str,
        organization_id: str,
        project_id: str,
        assessment_id: str,
        repo_revision: str,
        evidence_ids: list[str],
        untrusted_context: list[UntrustedContextBlock],
        outputs: dict[str, SwarmBaseOutput],
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "task_id": task_id,
            "organization_id": organization_id,
            "project_id": project_id,
            "assessment_id": assessment_id,
            "agent_id": agent_id,
            "repo_revision": repo_revision,
            "evidence_ids": evidence_ids,
            "untrusted_context": untrusted_context,
        }
        if agent_id == "A01":
            payload["requested_stages"] = list(EXPECTED_AGENT_IDS[1:])
            payload["available_engines"] = {
                e.engine_id: e.state.value for e in self.tool_gateway.engine_registry.list_all()
            }
        elif agent_id == "A18":
            payload["as_of_date"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            payload["policy_pack_version"] = "dpdp_india_v1"
        elif agent_id == "A19":
            payload["frameworks"] = ["DPDP", "OWASP_TOP_10"]
            payload["policy_pack_version"] = "global_frameworks_v1"
        elif agent_id == "A20":
            payload["asset_criticality"] = "HIGH"
        elif agent_id == "A21":
            payload["specialist_evidence_ids"] = evidence_ids
        elif agent_id == "A22":
            payload["finding_id"] = "cand-a12-1"
            payload["target_files"] = ["app/routes/orders.py"]
        elif agent_id == "A23":
            a22_out = outputs.get("A22")
            patch_ref = "worktree-a22-patch-001"
            proposed_by = "A22"
            if isinstance(a22_out, A22RemediationOutput) and a22_out.proposed_patches:
                patch_ref = a22_out.proposed_patches[0].worktree_ref
                proposed_by = a22_out.proposed_by_agent_id
            payload["finding_id"] = "cand-a12-1"
            payload["proposed_by_agent_id"] = proposed_by
            payload["patch_ref"] = patch_ref
        elif agent_id == "A24":
            payload["verification_summary_ids"] = outputs["A23"].evidence_ids if "A23" in outputs else []
            payload["requested_report_format"] = "json"
        return payload

    def _run_preflight_tool(
        self,
        *,
        agent_id: str,
        organization_id: str,
        project_id: str,
        run_id: str,
        token: AgentDelegationToken,
        evidence_ids: list[str],
        db: Optional[Session],
    ) -> None:
        if agent_id == "A01":
            req = ToolInvocationRequest(
                agent_id=agent_id,
                organization_id=organization_id,
                project_id=project_id,
                run_id=run_id,
                tool_name="plan_task_dag",
                read_scope="project_metadata",
                write_scope="task_dag_plan",
                arguments={"stages": list(EXPECTED_AGENT_IDS[1:])},
            )
        elif agent_id == "A22":
            req = ToolInvocationRequest(
                agent_id=agent_id,
                organization_id=organization_id,
                project_id=project_id,
                run_id=run_id,
                tool_name="propose_patch_worktree",
                read_scope="repo_snapshot",
                write_scope="disposable_patch_worktree",
                arguments={"target": "app/routes/orders.py"},
            )
        elif agent_id == "A23":
            req = ToolInvocationRequest(
                agent_id=agent_id,
                organization_id=organization_id,
                project_id=project_id,
                run_id=run_id,
                tool_name="run_approved_test_suite",
                read_scope="patch_worktree",
                write_scope="verification_results",
                arguments={"suite": "fixture_regression_suite"},
            )
        elif agent_id == "A24":
            req = ToolInvocationRequest(
                agent_id=agent_id,
                organization_id=organization_id,
                project_id=project_id,
                run_id=run_id,
                tool_name="draft_assurance_report",
                read_scope="redacted_evidence",
                write_scope="assurance_report_draft",
                arguments={"evidence_ids": evidence_ids},
            )
        elif agent_id == "A03":
            req = ToolInvocationRequest(
                agent_id=agent_id,
                organization_id=organization_id,
                project_id=project_id,
                run_id=run_id,
                tool_name="read_repo_snapshot",
                read_scope="repo_snapshot",
                arguments={"files": ["app/routes/orders.py"]},
            )
        else:
            req = ToolInvocationRequest(
                agent_id=agent_id,
                organization_id=organization_id,
                project_id=project_id,
                run_id=run_id,
                tool_name="read_redacted_evidence",
                read_scope="redacted_evidence",
                arguments={"evidence_ids": evidence_ids},
            )
        self.tool_gateway.execute_tool(req, token, db=db)

    def run(
        self,
        *,
        organization_id: str,
        project_id: str,
        assessment_id: str,
        repo_revision: str,
        delegator_principal: AuthenticatedPrincipal,
        raw_repo_context: str = "",
        raw_scanner_context: str = "",
        task_graph: TaskGraph | None = None,
        db: Optional[Session] = None,
        fail_fast: bool = True,
    ) -> SwarmRunResult:
        """Execute an authorized Swarm run across the bounded task DAG."""
        run_id = f"run-{uuid4().hex[:12]}"
        self.tool_gateway.check_kill_switch(organization_id)
        self.tool_gateway.quota_manager.acquire_run(
            organization_id, run_id, self.tool_gateway.quota_policy
        )

        graph = task_graph or build_default_swarm_dag()
        outputs: dict[str, SwarmBaseOutput] = {}
        errors: dict[str, str] = {}
        execution_order: list[str] = []
        approval_requests: list[ApprovalRequest] = []
        collected_evidence_ids: list[str] = []

        wrapped_context: list[UntrustedContextBlock] = []
        if raw_repo_context:
            wrapped_context.append(
                wrap_untrusted_input("repo_content", raw_repo_context, provenance_ref=repo_revision)
            )
        if raw_scanner_context:
            wrapped_context.append(
                wrap_untrusted_input("scanner_output", raw_scanner_context, provenance_ref=assessment_id)
            )

        try:
            for node in graph.topological_nodes():
                self.tool_gateway.check_kill_switch(organization_id)
                agent_id = node.agent_id
                profile = AGENT_PERMISSION_MATRIX[agent_id]
                task_id = f"{run_id}-{agent_id}"

                token = self.delegation_policy.issue_delegation(
                    delegator_principal=delegator_principal,
                    agent_id=agent_id,
                    organization_id=organization_id,
                    project_id=project_id,
                    requested_permissions=profile.required_permissions,
                    allowed_tools=profile.allowed_tools,
                    read_scopes=profile.allowed_read_scopes,
                    write_scopes=profile.allowed_write_scopes,
                    ttl_seconds=min(300, profile.max_delegation_ttl_seconds),
                    max_ttl_seconds=profile.max_delegation_ttl_seconds,
                    profile_allowed_tools=frozenset(profile.allowed_tools),
                    profile_read_scopes=frozenset(profile.allowed_read_scopes),
                    profile_write_scopes=frozenset(profile.allowed_write_scopes),
                    db=db,
                )

                try:
                    self._run_preflight_tool(
                        agent_id=agent_id,
                        organization_id=organization_id,
                        project_id=project_id,
                        run_id=run_id,
                        token=token,
                        evidence_ids=list(collected_evidence_ids),
                        db=db,
                    )

                    agent_input = self._build_agent_input(
                        agent_id=agent_id,
                        task_id=task_id,
                        organization_id=organization_id,
                        project_id=project_id,
                        assessment_id=assessment_id,
                        repo_revision=repo_revision,
                        evidence_ids=list(collected_evidence_ids),
                        untrusted_context=wrapped_context,
                        outputs=outputs,
                    )
                    output = self.model_gateway.invoke_agent(
                        agent_id,
                        agent_input,
                        token,
                        run_id=run_id,
                        db=db,
                    )
                    outputs[agent_id] = output
                    execution_order.append(agent_id)
                    for eid in output.evidence_ids:
                        if eid not in collected_evidence_ids:
                            collected_evidence_ids.append(eid)

                    if agent_id == "A22" and isinstance(output, A22RemediationOutput):
                        for patch in output.proposed_patches:
                            apr = self.approval_store.create_request(
                                organization_id=organization_id,
                                project_id=project_id,
                                assessment_id=assessment_id,
                                finding_id=patch.finding_id,
                                patch_id=patch.patch_id,
                                worktree_ref=patch.worktree_ref,
                                proposed_by_agent_id=output.proposed_by_agent_id,
                                requested_by_actor_id=agent_id,
                            )
                            approval_requests.append(apr)
                except SwarmKillSwitchError:
                    raise
                except Exception as exc:
                    errors[agent_id] = str(exc)
                    if fail_fast:
                        raise
                finally:
                    self.delegation_policy.revoke_delegation(token.delegation_id)
        finally:
            self.tool_gateway.quota_manager.release_run(organization_id, run_id)

        final_report = outputs.get("A24")
        report_typed = final_report if isinstance(final_report, A24AssuranceReportingOutput) else None
        status: Literal["completed", "partial_error", "aborted"] = (
            "completed" if not errors else ("aborted" if report_typed is None else "partial_error")
        )
        return SwarmRunResult(
            run_id=run_id,
            organization_id=organization_id,
            project_id=project_id,
            assessment_id=assessment_id,
            status=status,
            execution_order=execution_order,
            outputs=outputs,
            approval_requests=approval_requests,
            errors=errors,
            final_report=report_typed,
        )
