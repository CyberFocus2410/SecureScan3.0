"""DPDP controls evaluation engine (FR-DPD, D-07, D-08, D-09, rules.md)."""
import logging
from pathlib import Path
import uuid
from datetime import date
from typing import Any, List, Optional
from sqlalchemy.orm import Session

from app.schemas.enums import ControlState, EvidenceTier, EffectiveDateStatus
from app.models.models import AuditModel, ControlResultModel, FindingModel, DpdpProfileModel
from app.services.policy_loader import get_policy_bundle
from app.dpdp.commencement import compute_effective_date_status
from app.dpdp.applicability import evaluate_dpdp_applicability
from app.dpdp.readiness import DpdpReadinessEngine

logger = logging.getLogger(__name__)


def evaluate_dpdp_controls(
    db: Session,
    audit_id: str,
    as_of_date: date | str | None = None,
    profile_answers: dict[str, Any] | None = None,
    target_dir: Path | None = None,
    live_dpdp_signals: dict[str, Any] | None = None,
) -> list[ControlResultModel]:
    """
    Evaluates all 18 DPDP controls against repository findings, evidence,
    and applicability profile answers.

    Guarantees:
    - Never declares a 'breach' or 'non-compliance'.
    - Links SEC-002/003/004/026 to DPDP-006 via DPDP-018 without declaring a breach.
    - Effective-date status is computed dynamically from as_of_date.
    - Readiness labels: evidence_supports / potential_gap / needs_documents / not_applicable / requires_legal_review.
    """
    bundle = get_policy_bundle()
    dpdp_policy = bundle.dpdp_controls.controls

    # Retrieve existing security findings and controls
    sec_findings = db.query(FindingModel).filter(FindingModel.audit_id == audit_id).all()
    sec_controls = db.query(ControlResultModel).filter(
        ControlResultModel.audit_id == audit_id,
        ControlResultModel.domain == "SECURITY"
    ).all()
    sec_ctrl_map = {c.control_id: c for c in sec_controls}

    # Retrieve profile answers from DB if not provided directly
    if profile_answers is None:
        prof = db.query(DpdpProfileModel).filter(DpdpProfileModel.audit_id == audit_id).first()
        profile_answers = prof.answers if prof and prof.answers else {}

    applicability = evaluate_dpdp_applicability(profile_answers)

    # Clear previous DPDP results for this audit
    db.query(ControlResultModel).filter(
        ControlResultModel.audit_id == audit_id,
        ControlResultModel.domain == "DPDP"
    ).delete()

    # Track relevant security findings for DPDP-018 linkage
    linkage_sec_ids = {"SEC-002", "SEC-003", "SEC-004", "SEC-026"}
    linked_sec_findings: list[FindingModel] = []
    for f in sec_findings:
        if any(sec_id.lower() in f.rule_id.lower() for sec_id in linkage_sec_ids) or f.category in ("secrets", "data_exposure"):
            linked_sec_findings.append(f)

    has_safeguard_gaps = any(
        sec_ctrl_map.get(sid) and sec_ctrl_map[sid].state in (ControlState.FAIL_EVIDENCED.value, ControlState.POTENTIAL_GAP.value)
        for sid in linkage_sec_ids
    ) or bool(linked_sec_findings)

    repo_eval_controls: dict[str, dict[str, Any]] = {}
    repo_pii_count = 0
    repo_proc_count = 0
    if target_dir is not None and Path(target_dir).exists():
        try:
            sec_finding_dicts = [
                {
                    "id": f.id,
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "priority": getattr(f, "priority", None),
                    "file_path": f.file_path,
                }
                for f in sec_findings
            ]
            repo_eval = DpdpReadinessEngine.evaluate(
                worktree_dir=Path(target_dir),
                security_findings=sec_finding_dicts,
                questionnaire_answers=profile_answers,
                as_of_date=as_of_date,
            )
            repo_pii_count = int(repo_eval.get("discovered_pii_count", 0) or 0)
            repo_proc_count = int(repo_eval.get("discovered_processors_count", 0) or 0)
            for c_item in repo_eval.get("controls", []):
                if isinstance(c_item, dict) and c_item.get("id"):
                    repo_eval_controls[str(c_item["id"])] = c_item
        except Exception as exc:
            logger.warning("Repo-level DPDP sub-scanner evaluation skipped: %s", exc)

    live = live_dpdp_signals or {}
    live_inspected = bool(live.get("target_url"))
    dpdp_results: list[ControlResultModel] = []

    for ctrl in dpdp_policy:
        ctrl_id = ctrl.id
        title = ctrl.title
        act_section = ctrl.act_section
        rules_ref = ctrl.rules_ref
        tier_str = ctrl.evidence_tier

        # 1. Compute dynamic effective date status
        eff_status, eff_date, eff_rationale = compute_effective_date_status(
            provision=f"{act_section} {rules_ref}",
            as_of_date=as_of_date
        )

        state = ControlState.NOT_VERIFIED
        readiness = "needs_documents"
        rationale = "Requires organizational policy or documentation review."
        evidence_tier = EvidenceTier.E3_SUPPLIED_DOCS

        # 2. Control Specific Predicates
        if ctrl_id == "DPDP-001":  # Scope & Applicability
            if applicability.status == "APPLICABLE":
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Available information is insufficient to verify this control."
            elif applicability.status == "NOT_APPLICABLE":
                state = ControlState.NOT_APPLICABLE
                readiness = "not_applicable"
                rationale = "Questionnaire indicates no digital personal data processing with India nexus."
            else:
                state = ControlState.NOT_VERIFIED
                readiness = "needs_documents"
                rationale = f"Applicability undetermined: {len(applicability.unanswered_questions)} question(s) remain unanswered."

        elif ctrl_id == "DPDP-002":  # Privacy Notice
            if live_inspected:
                if live.get("privacy_notice_found"):
                    urls = ", ".join(live.get("privacy_notice_urls") or []) or str(live.get("target_url"))
                    state = ControlState.PASS_EVIDENCED
                    readiness = "evidence_supports"
                    rationale = (
                        f"Live site inspection detected privacy notice/policy references ({urls}). "
                        "Statutory sufficiency of itemized disclosures still requires legal review."
                    )
                else:
                    state = ControlState.POTENTIAL_GAP
                    readiness = "potential_gap"
                    rationale = (
                        f"No accessible privacy notice/policy page detected on {live.get('target_url')} "
                        f"({live.get('pages_inspected', 0)} pages inspected)."
                    )
            elif repo_eval_controls.get("DPDP-002"):
                rc = repo_eval_controls["DPDP-002"]
                if rc.get("status") in ("Verified", "Implemented"):
                    state = ControlState.PASS_EVIDENCED
                    readiness = "evidence_supports"
                elif rc.get("status") == "Not detected":
                    state = ControlState.POTENTIAL_GAP
                    readiness = "potential_gap"
                else:
                    state = ControlState.NOT_VERIFIED
                    readiness = "requires_legal_review"
                rationale = str(rc.get("evidence_summary") or rationale)
            else:
                state = ControlState.NOT_VERIFIED
                readiness = "needs_documents"
                rationale = "Privacy notice requires live website inspection or organizational documentation review."

        elif ctrl_id == "DPDP-003":  # Free, specific, informed consent
            if live_inspected:
                trackers = live.get("third_party_trackers") or []
                if live.get("cookie_consent_detected"):
                    state = ControlState.PASS_EVIDENCED
                    readiness = "evidence_supports"
                    rationale = (
                        "Live site inspection observed cookie/consent management UI markers"
                        + (f" alongside {len(trackers)} third-party tracker(s) ({', '.join(trackers[:4])})." if trackers else ".")
                    )
                elif trackers:
                    state = ControlState.POTENTIAL_GAP
                    readiness = "potential_gap"
                    rationale = (
                        f"Live site loads {len(trackers)} third-party tracker domain(s) ({', '.join(trackers[:4])}) "
                        "without an observed prior consent banner."
                    )
                else:
                    state = ControlState.NOT_VERIFIED
                    readiness = "requires_legal_review"
                    rationale = "No consent banner or third-party tracker scripts observed in public HTML; verify backend consent capture."
            elif repo_eval_controls.get("DPDP-003"):
                rc = repo_eval_controls["DPDP-003"]
                rationale = str(rc.get("evidence_summary") or rationale)
                readiness = "potential_gap" if rc.get("status") == "Not detected" else "requires_legal_review"
                state = ControlState.POTENTIAL_GAP if rc.get("status") == "Not detected" else ControlState.NOT_VERIFIED

        elif ctrl_id == "DPDP-004":  # Consent withdrawal mechanism
            has_withdrawal_route = any("withdraw" in f.file_path.lower() or "consent" in f.file_path.lower() for f in sec_findings)
            if live_inspected and live.get("data_principal_rights_mentioned"):
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Live site mentions consent withdrawal / erasure rights; verify ease-of-withdrawal parity in authenticated UI."
            elif has_withdrawal_route:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Available information is insufficient to verify this control."
            else:
                state = ControlState.POTENTIAL_GAP
                readiness = "potential_gap"
                rationale = "No explicit consent withdrawal mechanism identified in surveyed API routes or live pages. Requires UI/UX verification."

        elif ctrl_id in ("DPDP-005", "DPDP-014"):  # PII discovery / Third-party processors & trackers
            trackers = live.get("third_party_trackers") or []
            if repo_pii_count > 0 or repo_proc_count > 0 or trackers:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = (
                    f"Real-time inspection cataloged {repo_pii_count} PII code pattern(s), "
                    f"{repo_proc_count} third-party processor/SDK reference(s), and "
                    f"{len(trackers)} live site tracker domain(s). Verify processor DPAs and purpose limitation."
                )
            elif repo_eval_controls.get(ctrl_id):
                rc = repo_eval_controls[ctrl_id]
                rationale = str(rc.get("evidence_summary") or rationale)
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"

        elif ctrl_id == "DPDP-006":  # Reasonable security safeguards
            live_sec_gaps: list[str] = []
            if live_inspected:
                if not live.get("https_enforced"):
                    live_sec_gaps.append("HTTPS not enforced on target URL")
                if not live.get("hsts_present"):
                    live_sec_gaps.append("Strict-Transport-Security header missing")
                cflags = live.get("cookie_flags") or {}
                if cflags.get("cookies_observed", 0) > 0 and (not cflags.get("all_secure") or not cflags.get("all_httponly")):
                    live_sec_gaps.append("observed cookies missing Secure/HttpOnly flags")

            if has_safeguard_gaps or live_sec_gaps:
                state = ControlState.POTENTIAL_GAP
                readiness = "potential_gap"
                extra = f" Live site checks noted: {'; '.join(live_sec_gaps)}." if live_sec_gaps else ""
                rationale = (
                    "Security assessment identified vulnerabilities or potential gaps in access control, "
                    "secret management, or data exposure (referenced via DPDP-018)."
                    f"{extra} Evaluated as potential technical safeguard gap; not a statutory declaration of breach."
                )
            else:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Available information is insufficient to verify this control."

        elif ctrl_id in ("DPDP-008", "DPDP-009", "DPDP-010"):  # Retention / Erasure / Data Principal Rights
            if live_inspected and live.get("data_principal_rights_mentioned"):
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = (
                    "Live privacy/terms text references Data Principal rights (correction/erasure). "
                    "Public HTTP inspection cannot verify backend database deletion or retention schedules."
                )
            elif repo_eval_controls.get(ctrl_id):
                rc = repo_eval_controls[ctrl_id]
                rationale = str(rc.get("evidence_summary") or rationale)
                state = ControlState.POTENTIAL_GAP if rc.get("status") == "Not detected" else ControlState.NOT_VERIFIED
                readiness = "potential_gap" if rc.get("status") == "Not detected" else "requires_legal_review"

        elif ctrl_id == "DPDP-017":  # Grievance Officer & DPO contact details
            if live_inspected:
                if live.get("grievance_dpo_contact_found"):
                    contacts = ", ".join(live.get("contact_emails_redacted") or [])
                    state = ControlState.PASS_EVIDENCED
                    readiness = "evidence_supports"
                    rationale = (
                        f"Live site inspection detected Grievance Officer / DPO disclosure"
                        + (f" (contacts: {contacts})." if contacts else ".")
                    )
                else:
                    state = ControlState.POTENTIAL_GAP
                    readiness = "potential_gap"
                    rationale = (
                        f"No Grievance Officer or DPO contact disclosure detected on public/privacy pages of {live.get('target_url')}."
                    )

        elif ctrl_id == "DPDP-011":  # Children's Data
            if profile_answers.get("processes_children_data") is False:
                state = ControlState.NOT_APPLICABLE
                readiness = "not_applicable"
                rationale = "Organizational profile attests application does not target or process children's personal data."
            elif profile_answers.get("processes_children_data") is True:
                state = ControlState.POTENTIAL_GAP
                readiness = "potential_gap"
                rationale = "Processing children's data confirmed. Verifiable parental consent mechanism must be established under Section 9."
            else:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Children's personal data applicability not specified in questionnaire. Status unknown."

        elif ctrl_id == "DPDP-013":  # Significant Data Fiduciary (SDF)
            if profile_answers.get("is_significant_data_fiduciary") is False:
                state = ControlState.NOT_APPLICABLE
                readiness = "not_applicable"
                rationale = "Entity is not notified as a Significant Data Fiduciary under Section 10."
            elif profile_answers.get("is_significant_data_fiduciary") is True:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "SDF designation applicable. Requires appointment of DPO, Data Protection Impact Assessment (DPIA), and independent audit."
            else:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "SDF notification status not answered in profile. Status unknown."

        elif ctrl_id == "DPDP-015":  # Cross-border transfers
            if profile_answers.get("cross_border_transfers") is False:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Available information is insufficient to verify this control."
            else:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Cross-border data flows require legal review against notified restricted jurisdictions under Section 16."

        elif ctrl_id == "DPDP-018":  # Personal Data Exposure Linkage
            if linked_sec_findings:
                state = ControlState.POTENTIAL_GAP
                readiness = "potential_gap"
                rationale = (
                    f"Linked {len(linked_sec_findings)} technical security finding(s) (SEC-002/003/004/026) "
                    "involving credential or personal data fields. Correlated to Section 8(5) safeguards without declaring a breach."
                )
            else:
                state = ControlState.NOT_VERIFIED
                readiness = "requires_legal_review"
                rationale = "Available information is insufficient to verify this control."

        else:
            state = ControlState.NOT_VERIFIED
            readiness = "needs_documents"
            rationale = "Governance control: requires formal documentation or legal review (beyond automated static source inspection)."

        # Map tier
        if "E1" in tier_str:
            evidence_tier = EvidenceTier.E1_SOURCE_CODE
        elif "E2" in tier_str:
            evidence_tier = EvidenceTier.E2_CONFIG_MANIFEST
        elif "E3" in tier_str:
            evidence_tier = EvidenceTier.E3_SUPPLIED_DOCS
        elif "E4" in tier_str:
            evidence_tier = EvidenceTier.E4_ORG_ATTESTATION

        model = ControlResultModel(
            id=str(uuid.uuid4()),
            audit_id=audit_id,
            control_id=ctrl_id,
            domain="DPDP",
            title=title,
            state=state.value,
            readiness_label=readiness,
            effective_date_status=eff_status.value,
            effective_date=eff_date,
            rationale=rationale,
            evidence_tier=evidence_tier.value
        )
        db.add(model)
        dpdp_results.append(model)

    db.commit()
    return dpdp_results
