"""WP-02A focused regression tests covering all 6 WP-02R blockers and MAJOR-01."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.core.db import Base
import app.models  # noqa: F401
from app.models.models import AuditModel, EvidenceModel, FindingModel, RepositoryModel, ScannerRunModel
from app.scanners.base import RawFinding, ScannerExecutionResult
from app.scanners.capabilities import (
    VERIFIED_TOOL_RECORDS,
    get_valid_verification_record,
)
from app.scanners.extended_tools import GrypeAdapter, PipAuditAdapter, TrivyAdapter
from app.scanners.offline_intel import inspect_snapshot, write_snapshot_manifest
from app.scanners.tool_catalog import (
    INTENSITY_TIER_POLICY,
    catalog_status,
    compute_intensity_coverage_summary,
)
from app.scanners.wave1_tools import CargoAuditAdapter, GovulncheckAdapter, TalismanAdapter
from app.scanners.wave3_sidecars import (
    BundlerAuditAdapter,
    CodeqlAdapter,
    DependencyCheckAdapter,
    DiveAdapter,
    FalcoRulesAdapter,
    OsqueryPostureAdapter,
    PsalmAdapter,
    ScancodeAdapter,
)
from app.schemas.enums import Confidence, ScannerName, Severity
from app.services.normalization import normalize_and_persist_scan_results


def test_psalm_config_handles_missing_vendor_and_rejects_exit1_and_invalid_json(tmp_path):
    (tmp_path / "vuln.php").write_text("<?php echo $_GET['id'];\n", encoding="utf-8")
    adapter = PsalmAdapter()
    assert 1 not in adapter.acceptable_exit_codes
    assert adapter.acceptable_exit_codes == (0, 2)

    cmd_no_vendor = " ".join(adapter.build_command("psalm", True, tmp_path, {}))
    assert "/repo/vendor" not in cmd_no_vendor

    (tmp_path / "vendor").mkdir()
    cmd_with_vendor = " ".join(adapter.build_command("psalm", True, tmp_path, {}))
    assert "/repo/vendor" in cmd_with_vendor

    with pytest.raises(ValueError):
        adapter.parse_output("", "config error", tmp_path, {})
    with pytest.raises(ValueError):
        adapter.parse_output("not-json", "", tmp_path, {})

    sample = json.dumps([
        {
            "type": "TaintedHtml",
            "message": "Detected tainted HTML",
            "file_path": "/repo/vuln.php",
            "line_from": 1,
            "line_to": 1,
            "snippet": "echo $_GET['id'];",
        }
    ])
    parsed = adapter.parse_output(sample, "", tmp_path, {})
    assert len(parsed) == 1
    assert parsed[0].rule_id == "psalm.TaintedHtml"


def test_scancode_removes_error_masking_and_rejects_empty_or_malformed_output(tmp_path):
    (tmp_path / "LICENSE").write_text("MIT\n", encoding="utf-8")
    adapter = ScancodeAdapter()
    ctx: dict = {}
    assert adapter.is_applicable(tmp_path, ctx) is True
    cmd = " ".join(adapter.build_command("scancode", True, tmp_path, ctx))
    assert "|| true" not in cmd
    assert 'echo "{}"' not in cmd
    assert adapter.acceptable_exit_codes == (0,)

    with pytest.raises(ValueError):
        adapter.parse_output("", "Exception: libmagic not found", tmp_path, ctx)
    with pytest.raises(ValueError):
        adapter.parse_output("{bad-json", "", tmp_path, ctx)
    with pytest.raises(ValueError):
        adapter.parse_output("{}", "", tmp_path, ctx)


def test_talisman_uses_valid_flag_no_masking_and_redacts_secrets(tmp_path):
    (tmp_path / ".git").mkdir()
    adapter = TalismanAdapter()
    cmd = " ".join(adapter.build_command("talisman", True, tmp_path, {}))
    assert "--reportDirectory" in cmd
    assert "--reportdirectory" not in cmd
    assert "|| true" not in cmd

    with pytest.raises(ValueError):
        adapter.parse_output("", "unknown flag", tmp_path, {})

    sample = json.dumps({
        "results": [
            {
                "filename": "id_rsa",
                "failure_list": [
                    {
                        "type": "filecontent",
                        "message": "Potential secret AKIAIOSFODNN7EXAMPLE in id_rsa",
                        "severity": "high",
                    }
                ],
            }
        ]
    })
    parsed = adapter.parse_output(sample, "", tmp_path, {})
    assert len(parsed) == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in parsed[0].description
    assert "AKIAIOSFODNN7EXAMPLE" not in parsed[0].raw_snippet


def test_codeql_pack_validation_and_readonly_mount(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print(1)\n", encoding="utf-8")

    # Invalid pack directory (missing qlpack.yml / codeql-pack.yml) -> INVALID_QUERY_PACK
    bad_pack = tmp_path / "empty_pack"
    bad_pack.mkdir()
    monkeypatch.setenv("CODEQL_QUERY_PACK_PATH", str(bad_pack))
    res_bad = CodeqlAdapter().execute(repo, {})
    assert res_bad.status == "NOT_VERIFIED"
    assert res_bad.error_code == "INVALID_QUERY_PACK"

    # Valid pack directory -> mounts read-only /intel/codeql-packs:ro in _extra_docker_opts
    good_pack = tmp_path / "good_pack"
    good_pack.mkdir()
    (good_pack / "qlpack.yml").write_text("name: test/python-queries\nversion: 0.1.0\n", encoding="utf-8")
    monkeypatch.setenv("CODEQL_QUERY_PACK_PATH", str(good_pack))
    monkeypatch.setattr("app.scanners.extended_tools.is_docker_sandbox_active", lambda: False)
    monkeypatch.setattr("app.scanners.extended_tools.find_cli_tool", lambda name: None)
    ctx: dict = {}
    res_good = CodeqlAdapter().execute(repo, ctx)
    assert res_good.error_code == "MISSING_CLI"
    assert ctx["_extra_docker_opts"]["cache_volume"].endswith(":/intel/codeql-packs:ro")


def test_verified_records_traceability_and_parserless_readiness_only():
    for tid, rec in VERIFIED_TOOL_RECORDS.items():
        assert rec.tool_id == tid
        assert rec.evidence_ref.startswith("docs/WP02A_BENCHMARK_RESULTS.md#")
        assert get_valid_verification_record(tid, rec.adapter_version) is not None
        # Version mismatch invalidates VERIFIED claim
        assert get_valid_verification_record(tid, "999.999.999") is None

    # Parser-less adapters MUST be READINESS_ONLY, never OPERATIONAL
    for cls in (DiveAdapter, FalcoRulesAdapter, OsqueryPostureAdapter):
        assert cls().readiness_only is True

    cat = catalog_status()
    by_id = {t["id"]: t for t in cat["tools"]}
    for tid in ("dive", "falcoctl", "osquery-posture", "joern"):
        assert by_id[tid]["capability_state"] == "READINESS_ONLY"
        assert by_id[tid]["status"] != "LIVE"


def test_all_seven_offline_sca_adapters_require_verified_snapshots_and_publisher_caveat(tmp_path, monkeypatch):
    intel_root = tmp_path / "intel"
    monkeypatch.setenv("SECURESCAN_OFFLINE_INTEL_DIR", str(intel_root))

    for cls in (
        DependencyCheckAdapter,
        TrivyAdapter,
        GrypeAdapter,
        PipAuditAdapter,
        CargoAuditAdapter,
        GovulncheckAdapter,
        BundlerAuditAdapter,
    ):
        inst = cls()
        assert inst.require_offline_intel is True
        assert inst.offline_intel_dataset is not None

    ds_dir = intel_root / "osv"
    ds_dir.mkdir(parents=True)
    (ds_dir / "osv.json").write_text('{"vulns": []}', encoding="utf-8")
    write_snapshot_manifest(ds_dir, dataset_id="osv", version="2026.12.11", payload_file="osv.json", record_count=0)
    snap = inspect_snapshot("osv", intel_root=intel_root)
    assert snap.status == "AVAILABLE"
    assert snap.publisher_authenticated is False
    assert "not_publisher_identity" in snap.integrity_scope


def test_evidence_bridge_persists_provenance_and_dedupe_preserves_corroboration(tmp_path):
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        repo = RepositoryModel(
            id="repo-1",
            canonical_url="https://github.com/example/demo",
            github_owner="example",
            github_repo="demo",
            last_commit_sha="abc123def456",
            organization_id="org-1",
            project_id="proj-1",
        )
        audit = AuditModel(
            id="audit-1",
            repository_id="repo-1",
            session_id="sess-1",
            status="SCANNING",
            current_stage="SCANNING",
            organization_id="org-1",
            project_id="proj-1",
            coverage_json={"intensity": "DEEP", "commit_sha": "abc123def456"},
        )
        db.add(repo)
        db.add(audit)
        db.commit()

        # Two scanners report the SAME canonical CWE-89 on line 10, plus a DISTINCT CWE-78 on line 10
        f_sqli_1 = RawFinding(
            rule_id="B608",
            title="SQL injection",
            description="SQLi with password=TopSecretPassword999",
            category="sast",
            severity=Severity.HIGH,
            native_severity="ERROR",
            confidence=Confidence.HIGH,
            file_path="app/db.py",
            start_line=10,
            end_line=10,
            raw_snippet="token=AKIAIOSFODNN7EXAMPLE",
            cwe_ids=["CWE-89"],
        )
        f_sqli_2 = RawFinding(
            rule_id="CWE-89",
            title="SQL injection (corroborated)",
            description="Second scanner corroborated SQLi",
            category="sast",
            severity=Severity.HIGH,
            native_severity="WARNING",
            confidence=Confidence.CONFIRMED,
            file_path="app/db.py",
            start_line=10,
            end_line=10,
            raw_snippet="cursor.execute(q)",
            cwe_ids=["CWE-89"],
        )
        f_cmdi = RawFinding(
            rule_id="B602",
            title="Command injection",
            description="Distinct vulnerability on same line",
            category="sast",
            severity=Severity.CRITICAL,
            native_severity="CRITICAL",
            confidence=Confidence.HIGH,
            file_path="app/db.py",
            start_line=10,
            end_line=10,
            raw_snippet="subprocess.Popen(x, shell=True)",
            cwe_ids=["CWE-78"],
        )

        res1 = ScannerExecutionResult(
            scanner=ScannerName.BANDIT,
            version="1.8.0",
            status="COMPLETED",
            duration_ms=50,
            raw_findings=[f_sqli_1, f_cmdi],
            source_tool="bandit",
            execution_ref="rcpt-bandit-1",
        )
        res2 = ScannerExecutionResult(
            scanner=ScannerName.SEMGREP,
            version="1.102.0",
            status="COMPLETED",
            duration_ms=70,
            raw_findings=[f_sqli_2],
            source_tool="semgrep",
            execution_ref="rcpt-semgrep-2",
        )

        total, has_fail = normalize_and_persist_scan_results(db, "audit-1", [res1, res2])
        assert has_fail is False
        # Distinct CWE-78 and CWE-89 MUST NOT be merged -> 2 FindingModel rows
        assert total == 2
        findings = db.query(FindingModel).filter(FindingModel.audit_id == "audit-1").all()
        assert len(findings) == 2

        # Corroborating secondary evidence MUST be preserved -> 3 EvidenceModel rows total
        evidences = db.query(EvidenceModel).filter(EvidenceModel.audit_id == "audit-1").all()
        assert len(evidences) == 3
        for ev in evidences:
            rd = ev.raw_data or {}
            assert rd.get("tool_id") in ("bandit", "semgrep")
            assert rd.get("tool_version") in ("1.8.0", "1.102.0")
            assert rd.get("native_severity") in ("ERROR", "WARNING", "CRITICAL")
            assert rd.get("source_revision") == "abc123def456"
            assert rd.get("organization_id") == "org-1"
            assert rd.get("project_id") == "proj-1"
            assert len(str(rd.get("evidence_digest") or "")) == 64
            assert "AKIAIOSFODNN7EXAMPLE" not in (ev.redacted_excerpt or "")

        runs = db.query(ScannerRunModel).filter(ScannerRunModel.audit_id == "audit-1").all()
        assert len(runs) == 2
        assert all((r.provenance or {}).get("canonical_evidence_state") == "Fail" for r in runs)
    finally:
        db.close()


def test_intensity_coverage_omission_reporting():
    assert set(INTENSITY_TIER_POLICY.keys()) == {"QUICK", "STANDARD", "DEEP"}
    std = compute_intensity_coverage_summary("STANDARD", ["bandit", "semgrep"])
    assert std["selected_intensity"] == "STANDARD"
    assert "license-checker" in std["omitted_by_intensity"]
    assert "bomctl" in std["omitted_by_intensity"]
    assert "psalm" in std["omitted_by_intensity"]
    assert "NOT verified" in std["omission_notice"]

    deep = compute_intensity_coverage_summary("DEEP", ["bandit", "license-checker", "psalm"])
    assert deep["omitted_by_intensity"] == []
    assert deep["omitted_by_intensity_count"] == 0
