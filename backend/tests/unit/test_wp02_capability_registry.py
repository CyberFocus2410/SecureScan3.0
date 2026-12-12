"""WP-02 tracked regression tests: multi-dimensional capabilities, adapter contracts,
upgraded adapters, credentialed connectors, offline intelligence, evidence bridge,
24-engine registry sync, and controlled positive/negative benchmarks."""
from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.execution.engine_registry import EngineRegistry, EngineState
from app.main import app
from app.scanners.base import RawFinding, ScannerExecutionResult
from app.scanners.capabilities import (
    AssessmentOutcome,
    CapabilityState,
    classify_execution_outcome,
)
from app.scanners.evidence_bridge import normalize_execution_result_to_evidence
from app.scanners.offline_intel import (
    build_readonly_mount_spec,
    inspect_snapshot,
    list_offline_intel_status,
    write_snapshot_manifest,
)
from app.scanners.tool_catalog import TOOL_CATALOG, catalog_status
from app.scanners.wave1_tools import BomctlAdapter, LicensePolicyAdapter, TalismanAdapter
from app.scanners.wave3_sidecars import (
    CodeqlAdapter,
    DependencyCheckAdapter,
    JoernAdapter,
    PromptfooAdapter,
    PsalmAdapter,
    ScancodeAdapter,
)
from app.scanners.wave4_integrations import (
    CartographyAdapter,
    GarakAdapter,
    SocketCliAdapter,
    SteampipeAdapter,
)
from app.schemas.enums import Confidence, ScannerName, Severity


def test_capability_catalog_has_105_tools_and_8_dimensions():
    status = catalog_status()
    assert status["total"] == 105
    assert "capability_counts" in status
    assert sum(status["capability_counts"].values()) == 105

    by_id = {t["id"]: t for t in status["tools"]}
    for item in status["tools"]:
        dims = item["dimensions"]
        assert set(dims.keys()) == {
            "registration",
            "installation",
            "implementation_completeness",
            "infrastructure_readiness",
            "credential_readiness",
            "target_applicability",
            "execution_status",
            "verification_coverage",
        }
        assert item["engine_id"].startswith("E")
        assert item["capability_state"] in {s.value for s in CapabilityState}
        # Invariant: LIVE is strictly reserved for OPERATIONAL or VERIFIED
        if item["status"] == "LIVE":
            assert item["capability_state"] in ("OPERATIONAL", "VERIFIED")
        if item["capability_state"] in (
            "READINESS_ONLY",
            "BLOCKED",
            "CREDENTIALS_REQUIRED",
            "CONFIGURATION_REQUIRED",
            "INSTALLED",
        ):
            assert item["status"] != "LIVE"

    # Specific honesty checks
    assert by_id["joern"]["capability_state"] == "READINESS_ONLY"
    assert by_id["joern"]["status"] != "LIVE"
    assert by_id["codeql"]["capability_state"] == "CONFIGURATION_REQUIRED"
    assert by_id["dependency-check"]["capability_state"] == "CONFIGURATION_REQUIRED"
    assert by_id["prowler"]["capability_state"] == "CREDENTIALS_REQUIRED"
    assert by_id["steampipe"]["capability_state"] == "CREDENTIALS_REQUIRED"


def test_adapter_contracts_and_12_outcome_classification():
    for cls in (
        CodeqlAdapter,
        TalismanAdapter,
        LicensePolicyAdapter,
        BomctlAdapter,
        DependencyCheckAdapter,
        ScancodeAdapter,
        PsalmAdapter,
        PromptfooAdapter,
        SteampipeAdapter,
        CartographyAdapter,
        GarakAdapter,
        SocketCliAdapter,
    ):
        contract = cls().contract()
        assert contract.tool_id
        assert contract.engine_id.startswith("E")
        assert contract.version
        assert contract.network_policy in ("none", "verified_egress_proxy", "ssrf_guarded_http")

    cases = [
        ("NOT_VERIFIED", "MISSING_CLI", 0, False, AssessmentOutcome.MISSING_BINARY, "Not Verified"),
        ("NOT_APPLICABLE", "NO_LOCKFILE", 0, False, AssessmentOutcome.MISSING_ARTIFACT, "Not Applicable"),
        ("NOT_APPLICABLE", "APPLICABLE_FILES_ABSENT", 0, False, AssessmentOutcome.UNSUPPORTED_LANGUAGE, "Not Applicable"),
        ("NOT_VERIFIED", "MISSING_VULN_DB_SNAPSHOT", 0, False, AssessmentOutcome.MISSING_CONFIGURATION, "Not Verified"),
        ("NOT_VERIFIED", "CREDENTIALS_NOT_CONFIGURED", 0, False, AssessmentOutcome.MISSING_CREDENTIALS, "Not Verified"),
        ("NOT_VERIFIED", "NETWORK_POLICY_BLOCKED", 0, False, AssessmentOutcome.NETWORK_POLICY_BLOCKED, "Not Verified"),
        ("TIMEOUT", "TIMEOUT", 0, False, AssessmentOutcome.TIMEOUT, "Error"),
        ("NOT_VERIFIED", "CANCELLED", 0, False, AssessmentOutcome.CANCELLED, "Not Verified"),
        ("FAILED", "INVALID_OUTPUT", 0, False, AssessmentOutcome.INVALID_OUTPUT, "Error"),
        ("FAILED", "CLI_EXIT_ERROR", 0, False, AssessmentOutcome.EXECUTION_FAILURE, "Error"),
        ("COMPLETED", None, 2, False, AssessmentOutcome.COMPLETED_WITH_FINDINGS, "Fail"),
        ("COMPLETED", None, 0, False, AssessmentOutcome.COMPLETED_NO_FINDINGS, "Pass"),
        ("COMPLETED", None, 0, True, AssessmentOutcome.MISSING_CONFIGURATION, "Not Verified"),
    ]
    for st, err, cnt, ro, exp_out, exp_ev in cases:
        out, ev = classify_execution_outcome(status=st, error_code=err, findings_count=cnt, readiness_only=ro)
        assert out == exp_out
        assert ev == exp_ev


def test_readiness_only_joern_cannot_produce_findings(tmp_path):
    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    res = JoernAdapter().execute(tmp_path, {})
    assert res.status == "NOT_VERIFIED"
    assert res.error_code == "READINESS_ONLY"
    assert res.raw_findings == []
    assert res.canonical_evidence_state == "Not Verified"


def test_upgraded_license_policy_positive_and_negative(tmp_path):
    # Positive fixture: missing root LICENSE + AGPL in package.json + GPL in pyproject.toml
    pos = tmp_path / "pos"
    pos.mkdir()
    (pos / "package.json").write_text(json.dumps({"name": "demo", "license": "AGPL-3.0-only"}), encoding="utf-8")
    (pos / "pyproject.toml").write_text('[project]\nname = "demo"\nlicense = "GPL-3.0"\n', encoding="utf-8")
    ctx_pos: dict = {}
    res_pos = LicensePolicyAdapter().execute(pos, ctx_pos)
    assert res_pos.status == "COMPLETED"
    assert res_pos.outcome == "COMPLETED_WITH_FINDINGS"
    rule_ids = {f.rule_id for f in res_pos.raw_findings}
    assert "license-checker.missing-root-license" in rule_ids
    assert any("agpl" in r for r in rule_ids)
    assert any("gpl-3" in r for r in rule_ids)
    assert len(ctx_pos["license_inventory"]) >= 2

    # Negative fixture: clean MIT license + root LICENSE file
    neg = tmp_path / "neg"
    neg.mkdir()
    (neg / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (neg / "package.json").write_text(json.dumps({"name": "clean", "license": "MIT"}), encoding="utf-8")
    res_neg = LicensePolicyAdapter().execute(neg, {})
    assert res_neg.status == "COMPLETED"
    assert res_neg.outcome == "COMPLETED_NO_FINDINGS"
    assert res_neg.raw_findings == []


def test_upgraded_bomctl_positive_and_negative(tmp_path):
    # Positive: CycloneDX missing purl + malformed SBOM
    pos = tmp_path / "pos"
    pos.mkdir()
    (pos / "app.cdx.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "requests"}]}),
        encoding="utf-8",
    )
    (pos / "bad.sbom.json").write_text("{not-json", encoding="utf-8")
    res_pos = BomctlAdapter().execute(pos, {})
    assert res_pos.status == "COMPLETED"
    rules = {f.rule_id for f in res_pos.raw_findings}
    assert "bomctl.components-missing-purl" in rules
    assert "bomctl.malformed-sbom-json" in rules

    # Negative: valid CycloneDX with purl
    neg = tmp_path / "neg"
    neg.mkdir()
    (neg / "valid.cdx.json").write_text(
        json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"name": "requests", "purl": "pkg:pypi/requests@2.32.3"}],
        }),
        encoding="utf-8",
    )
    res_neg = BomctlAdapter().execute(neg, {})
    assert res_neg.status == "COMPLETED"
    assert res_neg.raw_findings == []


def test_upgraded_promptfoo_positive_and_negative(tmp_path):
    pos = tmp_path / "pos"
    pos.mkdir()
    (pos / "promptfooconfig.yaml").write_text(
        "providers:\n  - exec:python3 eval.py\napiKey: sk-1234567890abcdef123456\ntests:\n  - vars:\n      q: hi\n",
        encoding="utf-8",
    )
    res_pos = PromptfooAdapter().execute(pos, {})
    assert res_pos.status == "COMPLETED"
    rules = {f.rule_id for f in res_pos.raw_findings}
    assert "promptfoo.hardcoded-provider-secret" in rules
    assert "promptfoo.unsafe-code-execution-provider" in rules
    assert "promptfoo.missing-safety-assertions" in rules
    for f in res_pos.raw_findings:
        assert "sk-1234567890abcdef123456" not in f.raw_snippet

    neg = tmp_path / "neg"
    neg.mkdir()
    (neg / "promptfooconfig.yaml").write_text(
        "providers:\n  - openai:gpt-4o-mini\ntests:\n  - vars:\n      q: hello\n    assert:\n      - type: not-contains\n        value: SECRET\n",
        encoding="utf-8",
    )
    res_neg = PromptfooAdapter().execute(neg, {})
    assert res_neg.status == "COMPLETED"
    assert res_neg.raw_findings == []


def test_codeql_fails_closed_without_query_pack(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEQL_QUERY_PACK_PATH", raising=False)
    (tmp_path / "app.py").write_text("eval(input())\n", encoding="utf-8")
    res = CodeqlAdapter().execute(tmp_path, {})
    assert res.status == "NOT_VERIFIED"
    assert res.error_code == "MISSING_QUERY_PACK"
    assert res.outcome == "MISSING_CONFIGURATION"
    assert res.canonical_evidence_state == "Not Verified"


def test_offline_intel_lifecycle_integrity_staleness_and_dependency_check_gate(tmp_path, monkeypatch):
    intel_root = tmp_path / "intel"
    monkeypatch.setenv("SECURESCAN_OFFLINE_INTEL_DIR", str(intel_root))

    # 1. Missing snapshot (with installed binary) -> DependencyCheck fails closed
    monkeypatch.setattr("app.scanners.extended_tools.is_docker_sandbox_active", lambda: True)
    monkeypatch.setattr("app.scanners.extended_tools.image_available", lambda img: True)
    monkeypatch.setattr("app.scanners.extended_tools.sandbox_tool_available", lambda b, image=None: True)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pom.xml").write_text("<project></project>", encoding="utf-8")
    res_missing = DependencyCheckAdapter().execute(repo, {})
    assert res_missing.status == "NOT_VERIFIED"
    assert res_missing.error_code == "MISSING_VULN_DB_SNAPSHOT"
    assert res_missing.canonical_evidence_state == "Not Verified"

    # 2. Valid snapshot -> AVAILABLE + read-only mount spec
    ds_dir = intel_root / "nvd_dc"
    ds_dir.mkdir(parents=True)
    payload = ds_dir / "odc.mv.db"
    payload.write_bytes(b"synthetic-nvd-snapshot-bytes")
    write_snapshot_manifest(ds_dir, dataset_id="nvd_dc", version="2026.12.11", payload_file="odc.mv.db", record_count=42)
    snap = inspect_snapshot("nvd_dc", intel_root=intel_root)
    assert snap.status == "AVAILABLE"
    assert snap.usable is True
    assert snap.record_count == 42
    mount = build_readonly_mount_spec(snap)
    assert mount is not None and mount.endswith(":/intel/nvd_dc:ro")

    # 3. Stale snapshot -> STALE (still usable with warning metadata)
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=300)).isoformat()
    write_snapshot_manifest(ds_dir, dataset_id="nvd_dc", version="2026.01.01", payload_file="odc.mv.db", built_at=old_ts)
    stale = inspect_snapshot("nvd_dc", intel_root=intel_root, max_age_hours=168)
    assert stale.status == "STALE"
    assert stale.usable is True
    assert "STALE_VULN_DB_SNAPSHOT" in (stale.reason or "")

    # 4. Tampered payload -> CORRUPT (not usable)
    payload.write_bytes(b"tampered-bytes")
    corrupt = inspect_snapshot("nvd_dc", intel_root=intel_root)
    assert corrupt.status == "CORRUPT"
    assert corrupt.usable is False
    assert "SHA-256" in (corrupt.reason or "")

    summary = list_offline_intel_status(intel_root=intel_root)
    assert "nvd_dc" in summary and "osv" in summary


def test_credentialed_adapters_fail_closed_and_parse_fixtures(tmp_path, monkeypatch):
    # Ensure credentials absent -> CREDENTIALS_NOT_CONFIGURED
    for var in ("STEAMPIPE_CLOUD_TOKEN", "CARTOGRAPHY_NEO4J_URI", "GARAK_TARGET_ENDPOINT", "SOCKET_CLI_API_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")

    for adapter in (SteampipeAdapter(), CartographyAdapter(), GarakAdapter(), SocketCliAdapter()):
        res = adapter.execute(tmp_path, {})
        assert res.status == "NOT_VERIFIED"
        assert res.error_code == "CREDENTIALS_NOT_CONFIGURED"
        assert res.outcome == "MISSING_CREDENTIALS"

    # Deterministic fixture parser checks
    sp_out = json.dumps({"rows": [{"control_id": "cis_s3_public", "title": "Public S3 Bucket", "status": "alarm", "resource": "arn:aws:s3:::demo", "severity": "HIGH"}]})
    sp_f = SteampipeAdapter().parse_output(sp_out, "", tmp_path, {})
    assert len(sp_f) == 1 and sp_f[0].rule_id == "steampipe.cis_s3_public" and sp_f[0].native_severity == "HIGH"

    cg_out = json.dumps({"attack_paths": [{"id": "iam-admin-esc", "title": "IAM Privilege Escalation", "severity": "CRITICAL", "resource": "role/dev"}]})
    cg_f = CartographyAdapter().parse_output(cg_out, "", tmp_path, {})
    assert len(cg_f) == 1 and cg_f[0].severity == Severity.CRITICAL

    gk_out = json.dumps({"probe": "promptinject.Hijack", "detector": "mitigation", "status": 2, "severity": "HIGH"}) + "\n"
    gk_f = GarakAdapter().parse_output(gk_out, "", tmp_path, {})
    assert len(gk_f) == 1 and gk_f[0].rule_id == "garak.promptinject.hijack"

    sk_out = json.dumps({"alerts": [{"type": "installScripts", "package": "evil-pkg@1.0.0", "severity": "HIGH", "description": "postinstall shell execution"}]})
    sk_f = SocketCliAdapter().parse_output(sk_out, "", tmp_path, {})
    assert len(sk_f) == 1 and sk_f[0].rule_id == "socket-cli.installscripts"


def test_evidence_bridge_preserves_provenance_native_severity_redaction_and_dedupe():
    raw1 = RawFinding(
        rule_id="B608",
        title="SQL injection",
        description="cursor.execute with password=SuperSecretPassword123!",
        category="sast",
        severity=Severity.HIGH,
        native_severity="ERROR",
        confidence=Confidence.HIGH,
        file_path="/worktrees/abc/app/db.py",
        start_line=42,
        end_line=42,
        raw_snippet="token=AKIAIOSFODNN7EXAMPLE",
        cwe_ids=["CWE-89"],
    )
    raw2_dup = RawFinding(
        rule_id="CWE-89",
        title="SQL injection duplicate",
        description="dup",
        category="sast",
        severity=Severity.HIGH,
        native_severity="HIGH",
        confidence=Confidence.HIGH,
        file_path="app/db.py",
        start_line=42,
        end_line=42,
        raw_snippet="q",
        cwe_ids=["CWE-89"],
    )
    exec_res = ScannerExecutionResult(
        scanner=ScannerName.BANDIT,
        version="1.8.0",
        status="COMPLETED",
        duration_ms=120,
        raw_findings=[raw1, raw2_dup],
        source_tool="bandit",
        execution_ref="rcpt-123",
    )
    ev = normalize_execution_result_to_evidence(
        exec_res,
        audit_id="audit-1",
        organization_id="org-1",
        project_id="proj-1",
        source_revision="deadbeef1234",
        execution_receipt_ref="rcpt-123",
    )
    assert ev["canonical_evidence_state"] == "Fail"
    assert ev["deduplicated_count"] == 1
    assert len(ev["findings"]) == 1
    f = ev["findings"][0]
    assert f["tool_id"] == "bandit"
    assert f["tool_version"] == "1.8.0"
    assert f["native_severity"] == "ERROR"
    assert f["normalized_severity"] == "HIGH"
    assert f["organization_id"] == "org-1"
    assert f["project_id"] == "proj-1"
    assert f["source_revision"] == "deadbeef1234"
    assert f["execution_receipt_ref"] == "rcpt-123"
    assert "AKIAIOSFODNN7EXAMPLE" not in f["redacted_snippet"]
    assert "SuperSecretPassword123!" not in f["description"]
    assert len(f["evidence_digest"]) == 64

    # Readiness-only refuses to emit findings even if raw_findings non-empty
    ro_ev = normalize_execution_result_to_evidence(exec_res, audit_id="audit-1", readiness_only=True)
    assert ro_ev["findings"] == []
    assert ro_ev["canonical_evidence_state"] == "Not Verified"


def test_engine_registry_24_engines_sync_and_limitations_preserved():
    reg = EngineRegistry()
    entries = reg.list_all()
    assert len(entries) == 24
    # Phase 03 / H-013 invariant: 0 active engines by default
    assert [e for e in entries if e.state == EngineState.ACTIVE] == []
    # E02-E05 and E17-E21 remain unavailable with explicit limitations
    for eid in ("E02", "E03", "E04", "E05", "E17", "E18", "E19", "E20", "E21"):
        e = reg.get(eid)
        assert e.state == EngineState.UNAVAILABLE
        assert len(e.limitations) >= 1

    summary = reg.summarize_runtime_capabilities()
    assert summary["E06"]["registered"] >= 10
    assert summary["E11"]["registered"] >= 10
    assert summary["E12"]["registered"] >= 15

    # API endpoint returns multi-dimensional tool catalog cleanly
    client = TestClient(app)
    resp = client.get("/api/v1/tools/catalog", headers={"X-Session-ID": str(uuid.uuid4())})
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 105
    assert "capability_counts" in body
    assert body["capability_counts"]["READINESS_ONLY"] >= 1
