"""Synthesize SecureScan 3.0 subsystem records from real audit findings and repository trees."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.atlas.indexer import index_repository
from app.models.evidence import CanonicalFindingModel
from app.models.models import AuditModel, FindingModel, RepositoryModel
from app.models.persistence import (
    ReleaseGateDecisionModel,
    RemediationProposalModel,
    RiskScenarioModel,
    SwarmTaskModel,
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _map_severity(raw: Any) -> str:
    val = str(getattr(raw, "value", raw) or "MEDIUM").upper()
    if val in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        return val.title()
    return "Medium"


def _map_confidence(raw: Any) -> str:
    val = str(getattr(raw, "value", raw) or "MEDIUM").upper()
    if val in ("HIGH", "MEDIUM", "LOW"):
        return val.title()
    return "Medium"


def materialize_platform_3_0_artifacts(
    db: Session,
    *,
    audit: AuditModel,
    repo: RepositoryModel,
    target_dir: Path | None = None,
    coverage: dict[str, Any] | None = None,
) -> dict[str, int]:
    """Populate CanonicalFindings, Atlas, Risk, Remediation, Gateway, and Swarm tables for tenant-scoped audits."""
    if not audit.organization_id or not audit.project_id:
        return {}

    org_id = audit.organization_id
    proj_id = audit.project_id
    counts: dict[str, int] = {
        "canonical_findings": 0,
        "atlas_nodes": 0,
        "atlas_edges": 0,
        "risk_scenarios": 0,
        "remediation_proposals": 0,
        "release_gate_decisions": 0,
        "swarm_tasks": 0,
    }

    findings = db.query(FindingModel).filter(FindingModel.audit_id == audit.id).all()

    # 1. Universal Evidence Engine (CanonicalFindingModel)
    existing_fps = {
        row[0]
        for row in db.query(CanonicalFindingModel.fingerprint)
        .filter(CanonicalFindingModel.scan_id == audit.id)
        .all()
    }
    for f in findings:
        fp = _sha256(f"{audit.id}:{f.id}")
        if fp in existing_fps:
            continue
        sev = _map_severity(f.severity)
        conf = _map_confidence(f.confidence)
        ev_state = "Fail" if conf == "High" else "Potential Gap"
        db.add(
            CanonicalFindingModel(
                organization_id=org_id,
                project_id=proj_id,
                scan_id=audit.id,
                asset_id=(repo.canonical_url or repo.github_repo)[:128],
                fingerprint=fp,
                canonical_rule_id=(f.rule_id or f.category or "CUSTOM-RULE")[:128],
                rule_id=(f.rule_id or "CUSTOM-RULE")[:128],
                category=(str(getattr(f.category, "value", f.category) or "security"))[:64],
                title=(f.title or "Security Finding")[:512],
                description=f.description or "",
                severity=sev,
                confidence=conf,
                evidence_state=ev_state,
                validation_state="Discovered",
                engine_id=str(getattr(f.scanner_name, "value", f.scanner_name) or f.tool or "custom")[:64],
                engine_version="3.0.0",
                location_json={"file": f.file_path, "line_start": f.start_line, "line_end": f.end_line},
                evidence_references_json=[{"audit_id": audit.id, "finding_id": f.id}],
                related_findings_json=[],
                contradictory_evidence_json=[],
                compliance_controls_json=[],
                verification_status_json={"source": "audit_pipeline", "verified": conf == "High"},
                provenance_json={"audit_id": audit.id, "commit_sha": audit.commit_sha or "HEAD"},
            )
        )
        counts["canonical_findings"] += 1

    # 2. Repository Intelligence & Atlas (only when source tree exists on disk)
    if target_dir is not None and target_dir.exists():
        try:
            idx_res = index_repository(
                target_dir,
                revision=audit.commit_sha or "HEAD",
                organization_id=org_id,
                project_id=proj_id,
                repository_id=repo.id,
                max_files=1000,
            )
            n_nodes, n_edges = idx_res.graph.persist_to_db(
                db,
                organization_id=org_id,
                project_id=proj_id,
                repository_id=repo.id,
                replace_existing=True,
                commit=False,
            )
            counts["atlas_nodes"] = n_nodes
            counts["atlas_edges"] = n_edges
        except Exception as exc:
            import logging
            logging.getLogger(__name__).warning("Atlas indexing synthesis skipped due to error: %s", exc)

    # 3. Financial Risk Scenario (E24 FAIR-inspired bounded estimate)
    crit_count = sum(1 for f in findings if _map_severity(f.severity) == "Critical")
    high_count = sum(1 for f in findings if _map_severity(f.severity) == "High")
    med_count = sum(1 for f in findings if _map_severity(f.severity) == "Medium")
    if findings:
        freq_min = round(0.05 + crit_count * 0.05 + high_count * 0.02, 3)
        freq_mode = round(0.15 + crit_count * 0.12 + high_count * 0.05 + med_count * 0.01, 3)
        freq_max = round(min(1.0, freq_mode * 2.0), 3)
        loss_min = 10000.0
        loss_mode = float(25000 + crit_count * 35000 + high_count * 12000)
        loss_max = float(loss_mode * 3.0)
        eal = round(freq_mode * loss_mode, 2)
        p95 = round(freq_max * loss_max * 0.75, 2)
        db.add(
            RiskScenarioModel(
                organization_id=org_id,
                project_id=proj_id,
                name=f"Audit {audit.id[:8]} ({repo.github_repo})",
                engine_id="E24",
                assumptions_json={
                    "audit_id": audit.id,
                    "critical_findings": crit_count,
                    "high_findings": high_count,
                    "medium_findings": med_count,
                    "disclaimer": "Bounded FAIR-inspired estimate dependent on stated baseline assumptions; not an actuarial guarantee or predicted regulatory fine.",
                },
                frequency_min=freq_min,
                frequency_mode=freq_mode,
                frequency_max=freq_max,
                loss_min=loss_min,
                loss_mode=loss_mode,
                loss_max=loss_max,
                expected_annual_loss=eal,
                p95_loss=p95,
            )
        )
        counts["risk_scenarios"] += 1

    # 4. Resolve Remediation Proposals (proposed only; human approval required)
    top_findings = [f for f in findings if _map_severity(f.severity) in ("Critical", "High")][:10]
    for f in top_findings:
        db.add(
            RemediationProposalModel(
                organization_id=org_id,
                project_id=proj_id,
                finding_id=f.id,
                proposer_agent_id="A17-resolve",
                summary=(f.how_to_fix or f.technical_fix or f"Remediate {f.title} in {f.file_path}")[:500],
                patch_diff="",
                status="proposed",
                retest_passed=False,
                approver_user_id=None,
                live_github_writes=False,
            )
        )
        counts["remediation_proposals"] += 1

    # 5. Gateway Release Gate Decision
    missing_engines = []
    if coverage and isinstance(coverage.get("components"), list):
        missing_engines = [
            c.get("component")
            for c in coverage["components"]
            if c.get("status") in ("NOT_VERIFIED", "FAILED", "UNAVAILABLE", "TIMEOUT")
        ]
    if crit_count > 0 or high_count > 0:
        decision = "Blocked"
    elif missing_engines:
        decision = "Insufficient evidence"
    else:
        decision = "Ready within assessed scope"

    db.add(
        ReleaseGateDecisionModel(
            organization_id=org_id,
            project_id=proj_id,
            scan_id=audit.id,
            decision=decision,
            evaluated_findings=len(findings),
            missing_engines_json=missing_engines,
            gate_breakdown_json=[
                {"gate": "critical_high_findings", "status": "FAIL" if (crit_count + high_count) > 0 else "PASS", "count": crit_count + high_count},
                {"gate": "engine_coverage", "status": "INSUFFICIENT" if missing_engines else "PASS", "missing_count": len(missing_engines)},
            ],
            coverage_limitations_json=[
                "Release gate applies strictly within assessed repository scope and verified engine outputs.",
            ],
        )
    )
    counts["release_gate_decisions"] += 1

    # 6. AI Swarm Synthesis Task Records
    for agent_id, task_type, summary in (
        ("A01-atlas", "atlas_indexing", {"nodes": counts["atlas_nodes"], "edges": counts["atlas_edges"]}),
        ("A05-evidence", "evidence_normalization", {"canonical_findings": counts["canonical_findings"]}),
        ("A15-risk", "fair_risk_modeling", {"risk_scenarios": counts["risk_scenarios"]}),
        ("A17-resolve", "remediation_proposals", {"proposals": counts["remediation_proposals"]}),
        ("A21-gateway", "release_gate_evaluation", {"decision": decision}),
    ):
        db.add(
            SwarmTaskModel(
                organization_id=org_id,
                project_id=proj_id,
                agent_id=agent_id,
                task_type=task_type,
                status="completed",
                payload_json={"audit_id": audit.id, "repository_id": repo.id},
                result_json=summary,
            )
        )
        counts["swarm_tasks"] += 1

    db.commit()
    return counts
