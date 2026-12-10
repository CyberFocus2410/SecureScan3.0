"""Unit, gate, parser, and live-sidecar verification tests for Wave 3 heavy sidecar scanners."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.scanners.extended_tools import build_repo_file_index
from app.scanners.runner import _IMAGE_INSPECT_CACHE, _TOOL_IMAGE_CACHE, image_available, is_docker_sandbox_active
from app.scanners.wave3_sidecars import (
    BrakemanAdapter,
    BundlerAuditAdapter,
    CincAuditorAdapter,
    CodeqlAdapter,
    DependencyCheckAdapter,
    DiveAdapter,
    DockleAdapter,
    FalcoRulesAdapter,
    FeroxbusterAdapter,
    JoernAdapter,
    KicsAdapter,
    KyvernoAdapter,
    LynisAdapter,
    MobsfStaticAdapter,
    ModelScanAdapter,
    OsqueryPostureAdapter,
    OwaspZapAdapter,
    PlaywrightDpdpAdapter,
    PresidioPiiAdapter,
    PromptfooAdapter,
    PsalmAdapter,
    RestlerAdapter,
    ScancodeAdapter,
    SpotBugsAdapter,
)

FIXTURE_DIR = Path(__file__).resolve().parents[3] / "fixtures" / "tool-matrix"


def test_wave3_verified_target_and_missing_image_gates(tmp_path, monkeypatch):
    # Active DAST sidecars refuse unverified targets
    for cls in (OwaspZapAdapter, RestlerAdapter, FeroxbusterAdapter):
        res = cls().execute(tmp_path, {"target_url": "https://example.com", "target_verified": False})
        assert res.status == "NOT_APPLICABLE"
        assert res.error_code == "TARGET_NOT_VERIFIED"

    # When sidecar image is absent, static sidecar returns honest NOT_VERIFIED / MISSING_CLI (never fabricated PASS)
    monkeypatch.setattr("app.scanners.extended_tools.is_docker_sandbox_active", lambda: True)
    monkeypatch.setattr("app.scanners.extended_tools.image_available", lambda img: False)
    (tmp_path / "app.rb").write_text("eval(params[:x])\n", encoding="utf-8")
    res = BrakemanAdapter().execute(tmp_path, {"file_index": [tmp_path / "app.rb"]})
    assert res.status == "NOT_VERIFIED"
    assert res.error_code == "MISSING_CLI"


def test_wave3_sidecar_parsers(tmp_path):
    assert len(BrakemanAdapter().parse_output(
        json.dumps({"warnings": [{"warning_type": "Command Injection", "message": "Possible command injection", "file": "app/controllers/a.rb", "line": 9, "confidence": "High"}]}),
        "", tmp_path, {}
    )) == 1

    assert len(BundlerAuditAdapter().parse_output(
        json.dumps({"results": [{"gem": {"name": "rails"}, "advisory": {"cve": "CVE-2024-0001", "title": "XSS", "criticality": "high", "patched_versions": ["~> 7.1.3"]}}]}),
        "", tmp_path, {"gemfile_locks": ["Gemfile.lock"]}
    )) == 1

    assert len(PsalmAdapter().parse_output(
        json.dumps([{"type": "TaintedSql", "message": "Detected tainted SQL", "file_path": "/repo/db.php", "line_from": 14, "line_to": 14}]),
        "", tmp_path, {}
    )) == 1

    assert len(KicsAdapter().parse_output(
        json.dumps({"queries": [{"query_name": "Container Runs Privileged", "query_id": "q1", "severity": "HIGH", "files": [{"file_name": "/repo/k8s.yaml", "line": 11}]}]}),
        "", tmp_path, {}
    )) == 1

    assert len(KyvernoAdapter().parse_output(
        "pass: 0, fail: 1, warn: 0, error: 0 -> Privileged mode is disallowed",
        "", tmp_path, {"kyverno_manifests": ["k8s-deploy.yaml"]}
    )) == 1

    assert len(DockleAdapter().parse_output(
        json.dumps({"details": [{"code": "CIS-DI-0001", "title": "Create a user for the container", "level": "WARN", "alerts": ["Last user should not be root"]}]}),
        "", tmp_path, {"oci_tars": ["app.tar"]}
    )) == 1

    assert len(MobsfStaticAdapter().parse_output(
        json.dumps({"results": {"android_kotlin_hardcoded": {"metadata": {"description": "Hardcoded key", "severity": "ERROR"}, "files": [{"file_path": "/repo/Main.kt", "match_lines": [5, 5]}]}}}),
        "", tmp_path, {}
    )) == 1

    assert len(PresidioPiiAdapter().parse_output(
        json.dumps({"scanned_files": 4, "findings": [{"file": "/repo/sample.log", "line": 3, "entity_type": "IN_PAN", "score": 0.85}]}),
        "", tmp_path, {}
    )) == 1

    assert len(ModelScanAdapter().parse_output(
        json.dumps({"issues": [{"description": "Unsafe operator posix.system", "severity": "CRITICAL"}]}),
        "", tmp_path, {"modelscan_files": ["bad.pkl"]}
    )) == 1

    assert len(PlaywrightDpdpAdapter().parse_output(
        json.dumps({
            "url": "https://example.com",
            "pre_consent_trackers": ["google-analytics.com"],
            "has_accept_banner": True,
            "has_reject_parity": False,
            "pre_consent_cookies": [{"name": "sid", "secure": False}],
        }),
        "", tmp_path, {"target_url": "https://example.com"}
    )) == 3

    assert len(OwaspZapAdapter().parse_output(
        json.dumps({"site": [{"alerts": [{"pluginid": "10038", "name": "CSP Header Not Set", "riskcode": "2", "cweid": "693", "instances": [{"uri": "https://example.com"}]}]}]}),
        "", tmp_path, {"target_url": "https://example.com"}
    )) == 1

    assert len(FeroxbusterAdapter().parse_output(
        json.dumps({"type": "response", "status": 200, "url": "https://example.com/.env"}) + "\n",
        "", tmp_path, {}
    )) == 1

    assert len(DependencyCheckAdapter().parse_output(
        json.dumps({"dependencies": [{"filePath": "/repo/app.jar", "fileName": "app.jar", "vulnerabilities": [{"name": "CVE-2023-1234", "severity": "CRITICAL", "description": "RCE"}]}]}),
        "", tmp_path, {}
    )) == 1

    assert len(ScancodeAdapter().parse_output(
        json.dumps({"files": [{"path": "/repo/LICENSE", "license_detections": [{"license_expression_spdx": "GPL-3.0-only"}]}]}),
        "", tmp_path, {}
    )) == 1


def test_wave3_live_sidecar_execution_when_built(tmp_path):
    _IMAGE_INSPECT_CACHE.clear()
    _TOOL_IMAGE_CACHE.clear()
    if not is_docker_sandbox_active():
        return
    idx = build_repo_file_index(FIXTURE_DIR)
    if image_available("securescan-iac-heavy:local"):
        k_res = KyvernoAdapter().execute(FIXTURE_DIR, {"file_index": idx})
        assert k_res.status == "COMPLETED"
        assert len(k_res.raw_findings) >= 1
        l_res = LynisAdapter().execute(FIXTURE_DIR, {"file_index": idx})
        assert l_res.status == "COMPLETED"
        assert len(l_res.raw_findings) >= 1
    if image_available("securescan-ai:local"):
        (tmp_path / "kyc_dump.txt").write_text("Customer PAN ABCDE1234F submitted.\n", encoding="utf-8")
        p_res = PresidioPiiAdapter().execute(tmp_path, {"file_index": [tmp_path / "kyc_dump.txt"]})
        assert p_res.status == "COMPLETED"
        assert any("in_pan" in f.rule_id for f in p_res.raw_findings)
    if image_available("securescan-dast-browser:local"):
        pw_res = PlaywrightDpdpAdapter().execute(tmp_path, {"target_url": "https://securescan3.vercel.app"})
        assert pw_res.status == "COMPLETED"
