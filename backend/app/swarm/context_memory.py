"""Secure Context Preparation, Tenant-Scoped Working Memory & Inter-Agent Communication (WP-05 Tasks 05, 10, 11).

Security invariants:
- All context retrieval verifies organization_id + project_id + assessment_id ownership strictly.
- All untrusted repository/scanner snippets are secret-redacted and wrapped in nonce delimiters.
- Working memory separates current-run vs persistent historical scope, enforces bounded retention,
  blocks cross-tenant retrieval, and rejects untrusted instruction-override payloads.
- Inter-agent communication is bounded by max_followup_rounds and persisted as structured events.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.assessment_execution import execution_capabilities
from app.evidence.schemas import redact_evidence_text, redact_payload
from app.execution.app_isolation import engineering_capabilities
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import (
    AuditModel,
    EvidenceModel,
    FindingModel,
    RepositoryModel,
    ScannerRunModel,
)
from app.models.persistence import RemediationProposalModel, SwarmTaskModel
from app.swarm.contracts import UntrustedContextBlock
from app.swarm.gateway import _FORBIDDEN_UNTRUSTED_CONTROL_KEYS, wrap_untrusted_input

MAX_CONTEXT_FINDINGS = 40
MAX_CONTEXT_EVIDENCE = 40
MAX_CONTEXT_ATLAS_NODES = 40
MAX_MEMORY_ENTRIES_PER_RUN = 100
MAX_FOLLOWUP_ROUNDS = 2


class TenantContextAccessError(PermissionError):
    """Raised when context or memory access violates tenant/project/assessment ownership."""


class PreparedAgentContext(BaseModel):
    """Bounded, redacted, tenant-verified context package handed to a Swarm agent."""

    model_config = ConfigDict(extra="forbid")

    organization_id: str
    project_id: str
    assessment_id: str
    source_revision: str
    repository_metadata: dict[str, Any] = Field(default_factory=dict)
    valid_evidence_ids: list[str] = Field(default_factory=list)
    valid_finding_ids: list[str] = Field(default_factory=list)
    findings_summary: list[dict[str, Any]] = Field(default_factory=list)
    scanner_runs: list[dict[str, Any]] = Field(default_factory=list)
    atlas_summary: dict[str, Any] = Field(default_factory=dict)
    engineering_summary: dict[str, Any] | None = None
    capabilities: dict[str, Any] = Field(default_factory=dict)
    remediation_proposals_count: int = 0
    untrusted_blocks: list[UntrustedContextBlock] = Field(default_factory=list)
    context_limitations: list[str] = Field(default_factory=list)


def prepare_agent_context(
    db: Session,
    *,
    organization_id: str,
    project_id: str,
    assessment_id: str,
    max_findings: int = MAX_CONTEXT_FINDINGS,
    max_evidence: int = MAX_CONTEXT_EVIDENCE,
    max_atlas_nodes: int = MAX_CONTEXT_ATLAS_NODES,
) -> PreparedAgentContext:
    """Assemble bounded, secret-redacted, tenant-verified context for an authorized assessment."""
    audit = (
        db.query(AuditModel)
        .filter(
            AuditModel.id == assessment_id,
            AuditModel.organization_id == organization_id,
            AuditModel.project_id == project_id,
        )
        .first()
    )
    if audit is None:
        raise TenantContextAccessError(
            "CROSS_TENANT_OR_MISSING_ASSESSMENT: Assessment not found within authorized organization/project scope."
        )

    repo = (
        db.query(RepositoryModel)
        .filter(
            RepositoryModel.id == audit.repository_id,
            RepositoryModel.organization_id == organization_id,
            RepositoryModel.project_id == project_id,
        )
        .first()
    )
    source_rev = str(audit.commit_sha or (repo.last_commit_sha if repo else None) or "HEAD")
    limitations: list[str] = []

    all_findings = (
        db.query(FindingModel)
        .filter(FindingModel.audit_id == assessment_id)
        .order_by(FindingModel.id.asc())
        .all()
    )
    if len(all_findings) > max_findings:
        limitations.append(f"Context findings bounded to {max_findings} of {len(all_findings)} total findings.")
    bounded_findings = all_findings[:max_findings]

    all_evidence = (
        db.query(EvidenceModel)
        .filter(EvidenceModel.audit_id == assessment_id)
        .order_by(EvidenceModel.id.asc())
        .all()
    )
    if len(all_evidence) > max_evidence:
        limitations.append(f"Context evidence bounded to {max_evidence} of {len(all_evidence)} records.")
    bounded_evidence = all_evidence[:max_evidence]

    scanner_runs = (
        db.query(ScannerRunModel)
        .filter(ScannerRunModel.audit_id == assessment_id)
        .order_by(ScannerRunModel.id.asc())
        .limit(50)
        .all()
    )

    atlas_nodes = (
        db.query(AtlasNode)
        .filter(AtlasNode.organization_id == organization_id, AtlasNode.project_id == project_id)
        .order_by(AtlasNode.id.asc())
        .limit(max_atlas_nodes)
        .all()
    )
    atlas_edges = (
        db.query(AtlasEdge)
        .filter(AtlasEdge.organization_id == organization_id, AtlasEdge.project_id == project_id)
        .order_by(AtlasEdge.id.asc())
        .limit(max_atlas_nodes * 2)
        .all()
    )

    rem_count = (
        db.query(RemediationProposalModel)
        .filter(
            RemediationProposalModel.organization_id == organization_id,
            RemediationProposalModel.project_id == project_id,
        )
        .count()
    )

    # Wrap untrusted snippets strictly in nonce-fenced UntrustedContextBlock envelopes
    untrusted_blocks: list[UntrustedContextBlock] = []
    findings_summary: list[dict[str, Any]] = []
    for f in bounded_findings:
        clean_title = redact_evidence_text(str(f.title or f.rule_id))
        clean_snip = redact_evidence_text(str(f.redacted_snippet or ""))[:300]
        findings_summary.append(
            {
                "finding_id": f.id,
                "engine": getattr(f, "engine", None) or "E06",
                "tool": getattr(f, "tool", None) or f.scanner_name,
                "tool_version": getattr(f, "tool_version", None) or f.scanner_version,
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity,
                "file_path": f.file_path,
                "start_line": int(f.start_line or 1),
                "title": clean_title[:160],
            }
        )
        if clean_snip:
            untrusted_blocks.append(
                wrap_untrusted_input(
                    "scanner_output",
                    f"{f.file_path}:{f.start_line} [{f.rule_id}] {clean_snip}",
                    provenance_ref=f"finding:{f.id}",
                )
            )

    cov = audit.coverage_json or {}
    eng_summary = cov.get("engineering") if isinstance(cov.get("engineering"), dict) else None

    return PreparedAgentContext(
        organization_id=organization_id,
        project_id=project_id,
        assessment_id=assessment_id,
        source_revision=source_rev,
        repository_metadata={
            "repository_id": repo.id if repo else audit.repository_id,
            "name": repo.github_repo if repo else "unknown",
            "default_branch": repo.default_branch if repo else "main",
            "detected_languages": list(getattr(repo, "detected_languages", None) or []),
            "detected_frameworks": list(getattr(repo, "detected_frameworks", None) or []),
        },
        valid_evidence_ids=[ev.id for ev in bounded_evidence],
        valid_finding_ids=[f.id for f in bounded_findings],
        findings_summary=findings_summary,
        scanner_runs=[
            {
                "scanner": r.scanner,
                "version": r.version,
                "status": r.status,
                "findings_count": int(r.findings_count or 0),
                "error_code": r.error_code,
            }
            for r in scanner_runs
        ],
        atlas_summary={
            "node_count": len(atlas_nodes),
            "edge_count": len(atlas_edges),
            "node_types": sorted({n.node_type for n in atlas_nodes}),
            "observed_edges": sum(1 for e in atlas_edges if e.label == "observed"),
            "inferred_edges": sum(1 for e in atlas_edges if e.label == "inferred"),
        },
        engineering_summary=redact_payload(eng_summary) if eng_summary else None,
        capabilities={
            "execution": execution_capabilities(),
            "engineering": engineering_capabilities(),
        },
        remediation_proposals_count=rem_count,
        untrusted_blocks=untrusted_blocks[:25],
        context_limitations=limitations,
    )


class SwarmMemoryEntry(BaseModel):
    """Tenant-scoped working memory entry (WP-05 Task 10)."""

    model_config = ConfigDict(extra="forbid")

    memory_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    organization_id: str
    project_id: str
    assessment_id: str
    run_id: str
    task_id: str
    agent_id: str
    scope: Literal["current_run", "historical"] = "current_run"
    entry_type: Literal[
        "observation",
        "validated_conclusion",
        "pending_question",
        "contradiction",
        "limitation",
    ]
    summary: str = Field(..., min_length=1, max_length=1000)
    evidence_refs: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SwarmMemoryStore:
    """Relational, tenant-isolated Swarm working memory backed by SwarmTaskModel."""

    def write(
        self,
        db: Session,
        entry: SwarmMemoryEntry,
        *,
        lease_valid: bool = True,
    ) -> SwarmMemoryEntry:
        if not lease_valid:
            raise PermissionError("LEASE_FENCING_VIOLATION: Stale execution lease cannot write Swarm memory.")
        # Reject instruction-override / forbidden control markers in summary
        lower_sum = entry.summary.lower()
        for bad in _FORBIDDEN_UNTRUSTED_CONTROL_KEYS:
            if f'"{bad}"' in lower_sum or f"{bad}=" in lower_sum:
                raise PermissionError(f"MEMORY_INJECTION_BLOCKED: Prohibited control directive '{bad}' in memory entry.")

        existing_count = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.organization_id == entry.organization_id,
                SwarmTaskModel.project_id == entry.project_id,
                SwarmTaskModel.task_type == "swarm_memory",
            )
            .count()
        )
        if existing_count >= MAX_MEMORY_ENTRIES_PER_RUN * 5:
            # Bounded retention: trim oldest historical entry for this project
            oldest = (
                db.query(SwarmTaskModel)
                .filter(
                    SwarmTaskModel.organization_id == entry.organization_id,
                    SwarmTaskModel.project_id == entry.project_id,
                    SwarmTaskModel.task_type == "swarm_memory",
                )
                .order_by(SwarmTaskModel.created_at.asc())
                .first()
            )
            if oldest is not None:
                db.delete(oldest)

        redacted_entry = entry.model_copy(update={"summary": redact_evidence_text(entry.summary)})
        row = SwarmTaskModel(
            id=redacted_entry.memory_id,
            organization_id=redacted_entry.organization_id,
            project_id=redacted_entry.project_id,
            agent_id=redacted_entry.agent_id,
            task_type="swarm_memory",
            status=redacted_entry.scope,
            payload_json={
                "run_id": redacted_entry.run_id,
                "assessment_id": redacted_entry.assessment_id,
                "task_id": redacted_entry.task_id,
                "entry_type": redacted_entry.entry_type,
                "scope": redacted_entry.scope,
            },
            result_json=redacted_entry.model_dump(),
        )
        db.add(row)
        db.flush()
        return redacted_entry

    def read(
        self,
        db: Session,
        *,
        organization_id: str,
        project_id: str,
        run_id: str | None = None,
        scope: Literal["current_run", "historical", "all"] = "current_run",
        limit: int = 50,
    ) -> list[SwarmMemoryEntry]:
        q = db.query(SwarmTaskModel).filter(
            SwarmTaskModel.organization_id == organization_id,
            SwarmTaskModel.project_id == project_id,
            SwarmTaskModel.task_type == "swarm_memory",
        )
        if scope != "all":
            q = q.filter(SwarmTaskModel.status == scope)
        rows = q.order_by(SwarmTaskModel.created_at.desc()).limit(max(1, min(limit, 100))).all()
        out: list[SwarmMemoryEntry] = []
        for r in rows:
            res = r.result_json or {}
            if run_id and res.get("run_id") != run_id and scope == "current_run":
                continue
            try:
                out.append(SwarmMemoryEntry.model_validate(res))
            except Exception:
                continue
        return out


class InterAgentMessage(BaseModel):
    """Structured, bounded inter-agent communication event (WP-05 Task 11)."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    organization_id: str
    project_id: str
    run_id: str
    from_agent_id: str
    to_agent_id: str
    message_type: Literal[
        "delegation",
        "dependency_output",
        "corroboration_request",
        "contradiction_report",
        "followup_proposal",
        "verification_request",
    ]
    round_number: int = Field(default=1, ge=1, le=MAX_FOLLOWUP_ROUNDS)
    summary: str = Field(..., min_length=1, max_length=600)
    evidence_refs: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SwarmCommunicationBus:
    """Persists bounded inter-agent messages while preventing agent-to-agent permission rewriting."""

    def emit(self, db: Session, msg: InterAgentMessage, *, lease_valid: bool = True) -> InterAgentMessage:
        if not lease_valid:
            raise PermissionError("LEASE_FENCING_VIOLATION: Stale execution lease cannot emit Swarm events.")
        redacted = msg.model_copy(update={"summary": redact_evidence_text(msg.summary)})
        row = SwarmTaskModel(
            id=redacted.event_id,
            organization_id=redacted.organization_id,
            project_id=redacted.project_id,
            agent_id=redacted.from_agent_id,
            task_type="swarm_event",
            status=redacted.message_type,
            payload_json={
                "run_id": redacted.run_id,
                "to_agent_id": redacted.to_agent_id,
                "round_number": redacted.round_number,
            },
            result_json=redacted.model_dump(),
        )
        db.add(row)
        db.flush()
        return redacted
