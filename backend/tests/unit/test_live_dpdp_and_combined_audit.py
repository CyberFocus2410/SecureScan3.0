"""Tests for real-time Live Website DPDP Audit, Swarm synthesis, and combined target controls."""
from types import SimpleNamespace
import uuid

import pytest

from app.core.db import SessionLocal
from app.core.errors import SSRFBlockedError
from app.dpdp.live_site_audit import LiveSiteDpdpAuditor
from app.models.models import AuditModel, FindingModel, RepositoryModel
from app.models.platform import OrganizationModel, ProjectModel
from app.models.persistence import (
    ReleaseGateDecisionModel,
    RemediationProposalModel,
    SwarmTaskModel,
)
from app.services.dpdp_controls import evaluate_dpdp_controls
from app.workers.platform_synthesis import materialize_platform_3_0_artifacts


def test_live_site_dpdp_auditor_extracts_signals_and_blocks_ssrf(monkeypatch):
    """Verify live DPDP audit detects privacy notice, trackers, HSTS, cookies, and rejects loopback."""
    with pytest.raises(SSRFBlockedError):
        LiveSiteDpdpAuditor.audit("http://127.0.0.1:8000")

    import socket
    from unittest.mock import MagicMock

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.return_value = MagicMock(status_code=404, headers={}, text="")
    monkeypatch.setattr("app.dpdp.live_site_audit.httpx.Client", lambda **kwargs: mock_client)

    pages = [
        SimpleNamespace(
            url="https://example-app.com/",
            headers={
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Set-Cookie": "sid=abc123; HttpOnly; Secure; SameSite=Lax",
            },
            text=(
                "<html><body>"
                "<a href='/privacy-policy'>Privacy Policy</a>"
                "<button>Manage Cookies</button>"
                "<p>Contact Grievance Officer: dpo@example-app.com</p>"
                "<p>Right to erasure and withdraw consent anytime.</p>"
                "<script src='https://www.googletagmanager.com/gtag/js'></script>"
                "</body></html>"
            ),
            script_urls=["https://www.googletagmanager.com/gtag/js"],
        ),
        SimpleNamespace(
            url="https://example-app.com/privacy-policy",
            headers={"Strict-Transport-Security": "max-age=31536000"},
            text="We process personal data with purpose limitation. Data Fiduciary details and Grievance Officer dpo@example-app.com. " * 3,
            script_urls=[],
        ),
    ]

    result = LiveSiteDpdpAuditor.audit("https://example-app.com/", crawled_pages=pages)
    assert result["https_enforced"] is True
    assert result["hsts_present"] is True
    assert result["privacy_notice_found"] is True
    assert result["cookie_consent_detected"] is True
    assert result["grievance_dpo_contact_found"] is True
    assert result["data_principal_rights_mentioned"] is True
    assert result["third_party_trackers"] == ["googletagmanager.com"]
    assert "cannot verify internal backend retention schedules" in result["coverage_limitations"]


def test_dpdp_controls_and_platform_swarm_synthesis(tmp_path):
    """Verify evaluate_dpdp_controls uses live signals and Swarm synthesis populates 8 real agent tasks."""
    db = SessionLocal()
    try:
        org_id = str(uuid.uuid4())
        proj_id = str(uuid.uuid4())
        repo_id = str(uuid.uuid4())
        audit_id = str(uuid.uuid4())
        sid = str(uuid.uuid4())

        db.add(OrganizationModel(id=org_id, name="Test Org", slug=f"org-{org_id[:8]}"))
        db.add(ProjectModel(id=proj_id, organization_id=org_id, name="Test Proj", slug=f"proj-{proj_id[:8]}"))
        db.add(
            RepositoryModel(
                id=repo_id,
                organization_id=org_id,
                project_id=proj_id,
                github_owner="org",
                github_repo="repo",
                canonical_url=f"https://github.com/org/repo-{repo_id[:8]}",
                default_branch="main",
            )
        )
        db.add(
            AuditModel(
                id=audit_id,
                organization_id=org_id,
                project_id=proj_id,
                repository_id=repo_id,
                session_id=sid,
                scopes=["SECURITY", "DPDP", "DAST"],
                status="COMPLETED",
                current_stage="COMPLETED",
            )
        )
        db.add(
            FindingModel(
                id=str(uuid.uuid4()),
                audit_id=audit_id,
                fingerprint="fp-md5-1",
                scanner_name="semgrep",
                scanner_version="1.102.0",
                rule_id="sec-sast-weak-crypto-hash",
                category="crypto",
                severity="HIGH",
                confidence="HIGH",
                title="Weak MD5 hash",
                description="MD5 used for digest",
                file_path="app/hash.py",
                start_line=1,
                end_line=1,
                redacted_snippet="digest = hashlib.md5(data).hexdigest()",
                technical_fix="Replace hashlib.md5 with hashlib.sha256.",
            )
        )
        db.commit()

        (tmp_path / "app").mkdir()
        (tmp_path / "app" / "hash.py").write_text("import hashlib\ndigest = hashlib.md5(data).hexdigest()\n", encoding="utf-8")

        live_signals = {
            "target_url": "https://app.example.com",
            "pages_inspected": 2,
            "https_enforced": True,
            "hsts_present": False,
            "privacy_notice_found": False,
            "privacy_notice_urls": [],
            "cookie_consent_detected": False,
            "cookie_flags": {"cookies_observed": 0, "all_secure": False, "all_httponly": False, "all_samesite": False},
            "grievance_dpo_contact_found": False,
            "contact_emails_redacted": [],
            "third_party_trackers": ["googletagmanager.com"],
            "data_principal_rights_mentioned": False,
        }

        dpdp_controls = evaluate_dpdp_controls(
            db,
            audit_id,
            target_dir=tmp_path,
            live_dpdp_signals=live_signals,
        )
        by_id = {c.control_id: c for c in dpdp_controls}
        assert by_id["DPDP-002"].state == "POTENTIAL_GAP"
        assert by_id["DPDP-003"].state == "POTENTIAL_GAP"
        assert "googletagmanager.com" in by_id["DPDP-003"].rationale
        assert by_id["DPDP-017"].state == "POTENTIAL_GAP"

        coverage = {
            "complete": False,
            "components": {"gitleaks": "COMPLETED", "osv-scanner": "NOT_VERIFIED", "bandit": "COMPLETED"},
        }
        counts = materialize_platform_3_0_artifacts(
            db,
            audit=db.get(AuditModel, audit_id),
            repo=db.get(RepositoryModel, repo_id),
            target_dir=tmp_path,
            coverage=coverage,
            target_url="https://app.example.com",
            dast_summary={"executed": True, "target_url": "https://app.example.com", "dast_findings": 3},
            dpdp_summary={"evaluated": True, "controls_count": len(dpdp_controls)},
        )

        assert counts["swarm_tasks"] == 8
        assert counts["remediation_proposals"] == 1
        gate = db.query(ReleaseGateDecisionModel).filter_by(scan_id=audit_id).first()
        assert gate is not None
        assert gate.missing_engines_json == ["osv-scanner"]

        prop = db.query(RemediationProposalModel).filter_by(organization_id=org_id, project_id=proj_id).first()
        assert prop is not None
        assert "hashlib.sha256(" in prop.patch_diff

        tasks = db.query(SwarmTaskModel).filter_by(organization_id=org_id, project_id=proj_id).all()
        assert {t.agent_id for t in tasks} == {
            "A01-atlas",
            "A05-evidence",
            "A07-sast-triage",
            "A09-dast-verifier",
            "A13-dpdp-compliance",
            "A15-risk",
            "A17-resolve",
            "A21-gateway",
        }
    finally:
        db.close()
