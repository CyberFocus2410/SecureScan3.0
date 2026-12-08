"""Developer Markdown Report Exporter (Step 13, ADR-002)."""
import logging
from sqlalchemy.orm import Session
from app.reporting.collector import collect_audit_report_data
from app.core.security import redact_text

logger = logging.getLogger(__name__)


def _priority_for_finding(finding: dict) -> str:
    prio = finding.get("priority")
    if prio in ("P0", "P1", "P2", "P3"):
        return prio
    sev = str(finding.get("severity") or "MEDIUM").upper()
    return {"CRITICAL": "P0", "HIGH": "P1", "MEDIUM": "P2", "LOW": "P3", "INFO": "P3"}.get(sev, "P2")


def generate_markdown_report(audit_id: str, db: Session) -> str:
    """Generates structured, scan-driven developer Markdown report with zero raw secrets."""
    data = collect_audit_report_data(audit_id, db)
    meta = data.get("metadata", {})
    repo = data.get("repository", {})
    summary = data.get("executive_summary", {})
    findings = data.get("findings", [])
    sec_controls = data.get("security_controls", [])
    dpdp_controls = data.get("dpdp_controls", [])
    tool_runs = data.get("tool_versions", [])
    legal = data.get("legal_exposure", {})
    penalty_categories = legal.get("categories", [])
    evidence_gaps = data.get("evidence_gaps", [])

    p0 = sum(1 for f in findings if _priority_for_finding(f) == "P0")
    p1 = sum(1 for f in findings if _priority_for_finding(f) == "P1")
    p2 = sum(1 for f in findings if _priority_for_finding(f) == "P2")
    p3 = sum(1 for f in findings if _priority_for_finding(f) == "P3")

    target_url = repo.get("url") or "target"
    commit_sha = repo.get("commit_sha") or "unknown"
    created_date = str(meta.get("created_at") or "")[:10] or "unknown"

    lines = [
        "# SecureScan 3.0 — Security & DPDP Readiness Audit Report",
        f"> **Notice:** {meta.get('mandatory_header', 'Developer-assistance report — not a security certificate or legal opinion.')}  ",
        f"> **Audit ID:** `{meta.get('audit_id', audit_id)}` | **Target:** `{target_url}` | **Revision:** `{commit_sha}` | **Date:** {created_date}\n",
        "---",
        "\n## 1. Executive Summary & Priority Metrics",
        f"- **Status:** `{meta.get('status', 'UNKNOWN')}` (`{meta.get('evidence_status', 'UNKNOWN')}`)",
        f"- **Total Security Findings:** {len(findings)} ({summary.get('confirmed_count', 0)} confirmed, {summary.get('potential_count', 0)} potential)",
        f"- **Security Controls Assessed:** {len(sec_controls)} (Coverage: `{summary.get('security_coverage_ratio', '0%')}`)",
        f"- **DPDP Controls Assessed:** {len(dpdp_controls)}\n",
        "### Findings Breakdown by Priority",
        "| Priority | Level | Description | Count |",
        "|:---:|---|---|:---:|",
        f"| **P0** | Critical | Confirmed exploitability / immediate danger | {p0} |",
        f"| **P1** | High | High impact, conditional exploitability | {p1} |",
        f"| **P2** | Medium | Moderate risk / hardening gap | {p2} |",
        f"| **P3** | Low / Info | Informational / code hygiene | {p3} |",
        "\n---",
        "\n## 2. Detailed Technical Findings & Remediation",
    ]

    if not meta.get("mandatory_coverage", {}).get("complete", False):
        lines.insert(2, "> **Mandatory assessment coverage:** Incomplete or unverified.")
    if notice := meta.get("evidence_notice"):
        lines.insert(2, f"> **Evidence status:** {notice}")

    if not findings:
        lines.append("\nNo security findings were recorded for this scan.")
    else:
        for idx, f in enumerate(findings, 1):
            prio = _priority_for_finding(f)
            lines.extend([
                f"\n### #{idx} [{prio}] {f.get('title', 'Vulnerability')}",
                f"- **Rule ID:** `{f.get('rule_id')}` | **Scanner:** `{f.get('scanner_name') or 'custom'}`",
                f"- **Severity:** `{f.get('severity')}` | **Confidence:** `{f.get('confidence')}`",
                f"- **Location:** `{f.get('file_path')}`:{f.get('start_line', 1)}",
                f"- **Description:** {f.get('description', '')}",
            ])
            if f.get("redacted_snippet"):
                lines.append(f"- **Evidence Snippet:** `{f['redacted_snippet']}`")
            lines.extend([
                f"- **Remediation:** {f.get('how_to_fix') or f.get('technical_fix', 'Apply input validation and security controls.')}",
                f"- **Verification:** `{f.get('how_to_verify_fix') or f.get('validation_steps', 'Re-run scanner to verify remediation.')}`",
            ])

    lines.extend([
        "\n---",
        "\n## 3. India DPDP Act 2023 Readiness & Statutory Penalty Ceilings",
        f"> **Mandatory Legal Caveat:** *{legal.get('disclaimer', 'Potential legal category; applicability and liability not determined.')}*  ",
        "> SecureScan 3.0 strictly reports statutory upper ceilings under Section 33. It never calculates, predicts, or sums fines.\n",
    ])

    if dpdp_controls:
        lines.extend([
            "### Assessed DPDP Controls (This Scan)",
            "| Control ID | Title | State | Readiness | Rationale |",
            "|:---:|---|---|---:|---|",
        ])
        for c in dpdp_controls:
            rationale = str(c.get("rationale") or "").replace("\n", " ").replace("|", "/")
            lines.append(
                f"| **{c.get('id')}** | {c.get('title')} | `{c.get('state')}` | `{c.get('readiness_label', 'unknown')}` | {rationale} |"
            )
    else:
        lines.append("No DPDP controls were persisted for this audit.")

    if penalty_categories:
        lines.extend([
            "\n### Linked Statutory Penalty Categories (Section 33)",
            "| Schedule Item | Statutory Breach Provision | Statutory Ceiling | Linked Controls |",
            "|:---:|---|---|:---:|",
        ])
        for item in penalty_categories:
            lines.append(
                f"| **{item.get('item_id', 'Item')}** | {item.get('provision', '')} | {item.get('ceiling', '')} | {', '.join(item.get('linked_controls', [])) or 'N/A'} |"
            )

    lines.extend([
        "\n---",
        "\n## 4. Appendix: Pinned Tool Inventory",
    ])
    if tool_runs:
        lines.extend([
            "| Engine / Scanner | Version | Status | Findings | Duration |",
            "|---|---|---|---:|---:|",
        ])
        for run in tool_runs:
            ec = run.get("evidence_classification") or {}
            name = ec.get("engine") or run.get("scanner") or "unknown"
            ver = ec.get("version") or run.get("version") or "unknown"
            lines.append(
                f"| `{name}` | `{ver}` | `{run.get('status', 'UNKNOWN')}` | {run.get('findings_count', 0)} | {run.get('duration_ms', 0)} ms |"
            )
    else:
        lines.append("- No scanner execution runs were recorded for this audit.")

    if evidence_gaps:
        lines.append("\n### Evidence & Coverage Gaps")
        for gap in evidence_gaps:
            lines.append(f"- **{gap.get('component', 'Scanner')}:** {gap.get('reason', gap.get('status', 'Unverified'))}")

    raw_md = "\n".join(lines)
    return redact_text(raw_md)
