"""Unit tests for Wave 4 credentialed adapters, OpenVEX v0.2.0 collector, and EPSS/KEV/MITRE ATT&CK enricher."""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.core.db import Base
from app.models.models import AuditModel, FindingModel, RepositoryModel
from app.scanners.wave4_integrations import (
    CartographyAdapter,
    DependencyTrackVexEnricher,
    EpssKevAttackEnricher,
    GarakAdapter,
    GgshieldAdapter,
    OpenVexCollectorEnricher,
    ProwlerAdapter,
    PgAuditRlsVerifierAdapter,
    PyritAdapter,
    ScorecardAdapter,
    ScorecardGateAdapter,
    ScoutSuiteAdapter,
    SocketCliAdapter,
    SteampipeAdapter,
)


def test_wave4_credentialed_adapters_fail_closed_when_unconfigured(tmp_path, monkeypatch):
    for var in (
        "GITGUARDIAN_API_KEY",
        "GITHUB_AUTH_TOKEN",
        "SOCKET_CLI_API_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "STEAMPIPE_CLOUD_TOKEN",
        "CARTOGRAPHY_NEO4J_URI",
        "GARAK_TARGET_ENDPOINT",
        "PYRIT_TARGET_ENDPOINT",
    ):
        monkeypatch.delenv(var, raising=False)

    (tmp_path / "package.json").write_text('{"name":"x"}', encoding="utf-8")
    ctx = {"repo_url": "https://github.com/example/repo", "file_index": [tmp_path / "package.json"]}

    for cls in (
        GgshieldAdapter,
        ScorecardAdapter,
        ScorecardGateAdapter,
        SocketCliAdapter,
        ProwlerAdapter,
        ScoutSuiteAdapter,
        SteampipeAdapter,
        CartographyAdapter,
        GarakAdapter,
        PyritAdapter,
    ):
        res = cls().execute(tmp_path, dict(ctx))
        assert res.status == "NOT_VERIFIED", f"{cls.__name__} returned {res.status}"
        assert res.error_code == "CREDENTIALS_NOT_CONFIGURED"


def test_wave4_parsers(tmp_path):
    assert len(GgshieldAdapter().parse_output(
        json.dumps({"entities_with_incidents": [{"filename": "/repo/cfg.py", "incidents": [{"type": "AWS Keys", "occurrences": [{"line_start": 7}]}]}]}),
        "", tmp_path, {}
    )) == 1

    sc_json = json.dumps({
        "score": 4.2,
        "checks": [{"name": "Branch-Protection", "score": 0, "reason": "branch protection not enabled"}],
    })
    assert len(ScorecardAdapter().parse_output(sc_json, "", tmp_path, {})) == 1
    assert len(ScorecardGateAdapter().parse_output(sc_json, "", tmp_path, {})) == 1

    assert len(ProwlerAdapter().parse_output(
        json.dumps([{"status_code": "FAIL", "severity": "high", "finding_info": {"uid": "s3_public", "title": "Public S3 bucket"}}]),
        "", tmp_path, {}
    )) == 1

    assert len(ScoutSuiteAdapter().parse_output(
        json.dumps({"services": {"iam": {"findings": {"root-mfa": {"flagged_items": 1, "description": "Root MFA disabled", "level": "danger"}}}}}),
        "", tmp_path, {}
    )) == 1

    assert len(PyritAdapter().parse_output(
        json.dumps({"endpoint": "https://ai.example.com/chat", "results": [{"probe": "system_prompt_leak", "vulnerable": True}]}),
        "", tmp_path, {}
    )) == 1

    (tmp_path / "001_tenant.sql").write_text(
        "CREATE TABLE customer_invoices (id UUID PRIMARY KEY, organization_id UUID NOT NULL, total INT);\n",
        encoding="utf-8",
    )
    rls_res = PgAuditRlsVerifierAdapter().execute(tmp_path, {"file_index": [tmp_path / "001_tenant.sql"]})
    assert rls_res.status == "COMPLETED"
    assert any("missing-rls" in f.rule_id for f in rls_res.raw_findings)


def test_wave4_openvex_dependency_track_and_epss_kev_enrichers(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{(tmp_path / 'w4.db').as_posix()}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    (tmp_path / "product.openvex.json").write_text(json.dumps({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": {"name": "CVE-2021-44228"},
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
        }],
    }), encoding="utf-8")

    monkeypatch.setattr(
        EpssKevAttackEnricher,
        "_fetch_epss",
        staticmethod(lambda cves: {"CVE-2021-44228": {"epss": 0.9432, "percentile": 0.999}}),
    )
    monkeypatch.setattr(
        EpssKevAttackEnricher,
        "_fetch_cisa_kev",
        staticmethod(lambda: {"CVE-2021-44228"}),
    )

    with Session() as db:
        repo = RepositoryModel(
            id="r-1",
            github_owner="org",
            github_repo="app",
            canonical_url="https://github.com/org/app",
            default_branch="main",
        )
        audit = AuditModel(
            id="a-1",
            repository_id="r-1",
            session_id="00000000-0000-0000-0000-000000000001",
            scopes=["SECURITY", "DPDP"],
            status="SCANNING",
            current_stage="SCANNING",
            coverage_json={},
            created_at=datetime.utcnow(),
        )
        finding = FindingModel(
            id="f-1",
            audit_id="a-1",
            fingerprint="fp-1",
            scanner_name="trivy",
            scanner_version="0.77.0",
            rule_id="trivy.CVE-2021-44228",
            category="sca",
            severity="HIGH",
            confidence="CONFIRMED",
            title="Log4Shell CVE-2021-44228",
            description="Remote code execution in log4j CVE-2021-44228",
            file_path="pom.xml",
            start_line=1,
            end_line=1,
        )
        db.add_all([repo, audit, finding])
        db.commit()

        dt_res = DependencyTrackVexEnricher().enrich(db=db, audit_id="a-1", target_dir=tmp_path, context={})
        assert dt_res["status"] == "COMPLETED"

        vex_res = OpenVexCollectorEnricher().enrich(db=db, audit_id="a-1", target_dir=tmp_path, context={})
        assert vex_res["status"] == "COMPLETED"

        ti_res = EpssKevAttackEnricher().enrich(db=db, audit_id="a-1", target_dir=tmp_path, context={})
        assert ti_res["status"] == "COMPLETED"

        db.refresh(finding)
        db.refresh(audit)
        assert finding.severity == "CRITICAL"
        assert "CISA-KEV:CVE-2021-44228" in (finding.description or "")
        assert "EPSS:0.9432" in (finding.description or "")
        assert "OpenVEX: not_affected" in (finding.description or "")
        assert audit.coverage_json["openvex_document"]["@context"] == "https://openvex.dev/ns/v0.2.0"
        assert "CVE-2021-44228" in audit.coverage_json["threat_intel_enrichment"]["cisa_kev_active_exploits"]

    engine.dispose()
