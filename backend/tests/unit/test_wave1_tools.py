"""Unit and live-sandbox tests for Wave 1 static CLI adapters and built-in analyzers."""
from __future__ import annotations

import json
import pickle
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.scanners.extended_tools import build_repo_file_index
from app.scanners.runner import _TOOL_IMAGE_CACHE, is_docker_sandbox_active, sandbox_tool_available
from app.scanners.tool_catalog import get_static_adapters
from app.scanners.wave1_tools import (
    AiBomGeneratorAdapter,
    BearerAdapter,
    BomctlAdapter,
    CargoAuditAdapter,
    CbomCryptoInventoryAdapter,
    CheckmakeAdapter,
    ConftestAdapter,
    CosignSlsaAdapter,
    CppcheckAdapter,
    DetectSecretsAdapter,
    EslintSecurityAdapter,
    GovulncheckAdapter,
    GuardDogAdapter,
    HardenRunnerWorkflowAdapter,
    KeyEntropyCheckerAdapter,
    KingfisherAdapter,
    LicensePolicyAdapter,
    LlmGuardPromptAuditAdapter,
    NoSqlHardeningAdapter,
    NpmAuditAdapter,
    OmniBorLineageAdapter,
    PicklescanAdapter,
    PinactAdapter,
    PlutoAdapter,
    PolarisAdapter,
    PreCommitPostureAdapter,
    QuantumSafePqcAdapter,
    RuffSecurityAdapter,
    SchemaPiiClassifierAdapter,
    SopsPlaintextValidatorAdapter,
    TalismanAdapter,
    TerrascanAdapter,
    TfsecAdapter,
    WhispersAdapter,
    YarnAuditAdapter,
)

FIXTURE_DIR = Path(__file__).resolve().parents[3] / "fixtures" / "tool-matrix"


def test_wave1_builtin_analyzers_on_tool_matrix(tmp_path):
    idx = build_repo_file_index(FIXTURE_DIR)
    ctx = {"file_index": idx}

    cbom = CbomCryptoInventoryAdapter().execute(FIXTURE_DIR, dict(ctx))
    assert cbom.status == "COMPLETED"
    assert any("md5" in f.rule_id for f in cbom.raw_findings)

    pii = SchemaPiiClassifierAdapter().execute(FIXTURE_DIR, dict(ctx))
    assert pii.status == "COMPLETED"
    assert any("aadhaar" in f.rule_id for f in pii.raw_findings)

    hr = HardenRunnerWorkflowAdapter().execute(FIXTURE_DIR, dict(ctx))
    assert hr.status == "COMPLETED"
    assert any("write-all" in f.rule_id or "pr-target" in f.rule_id for f in hr.raw_findings)

    nosql = NoSqlHardeningAdapter().execute(FIXTURE_DIR, dict(ctx))
    assert nosql.status == "COMPLETED"
    assert any("redis" in f.rule_id for f in nosql.raw_findings)

    llm = LlmGuardPromptAuditAdapter().execute(FIXTURE_DIR, dict(ctx))
    assert llm.status == "COMPLETED"
    assert any("trust-remote-code" in f.rule_id for f in llm.raw_findings)

    omni = OmniBorLineageAdapter().execute(FIXTURE_DIR, dict(ctx))
    assert omni.status == "COMPLETED"
    assert any("unpinned" in f.rule_id for f in omni.raw_findings)

    # Dynamic secret/key/PQC/AI-BOM checks in isolated tmp_path (zero secrets in git)
    (tmp_path / ".env").write_text("DB_PASSWORD=super_plain_value_123\n", encoding="utf-8")
    (tmp_path / "weak.py").write_text("jwt_secret = 'aaaa1111'\nkey = rsa.generate_private_key(key_size=1024)\n", encoding="utf-8")
    (tmp_path / "model.pkl").write_bytes(pickle.dumps({"weights": [1, 2, 3]}))
    (tmp_path / ".pre-commit-config.yaml").write_text("repos:\n  - repo: https://example.com/r\n    rev: main\n", encoding="utf-8")

    t_ctx = {"file_index": build_repo_file_index(tmp_path)}
    sops_res = SopsPlaintextValidatorAdapter().execute(tmp_path, dict(t_ctx))
    assert sops_res.status == "COMPLETED" and len(sops_res.raw_findings) >= 1
    assert "super_plain_value_123" not in sops_res.raw_findings[0].raw_snippet

    ke_res = KeyEntropyCheckerAdapter().execute(tmp_path, dict(t_ctx))
    assert ke_res.status == "COMPLETED" and any("low-entropy" in f.rule_id for f in ke_res.raw_findings)

    pqc_res = QuantumSafePqcAdapter().execute(tmp_path, dict(t_ctx))
    assert pqc_res.status == "COMPLETED" and any("rsa-1024" in f.rule_id for f in pqc_res.raw_findings)

    pc_res = PreCommitPostureAdapter().execute(tmp_path, dict(t_ctx))
    assert pc_res.status == "COMPLETED" and any("mutable-hook-rev" in f.rule_id for f in pc_res.raw_findings)

    aibom_res = AiBomGeneratorAdapter().execute(tmp_path, dict(t_ctx))
    assert aibom_res.status == "COMPLETED" and any("pickle" in f.rule_id for f in aibom_res.raw_findings)


def test_wave1_cli_parsers_and_applicability(tmp_path):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    e_ctx = {"file_index": []}
    for cls in (
        BearerAdapter, EslintSecurityAdapter, CppcheckAdapter, WhispersAdapter,
        TalismanAdapter, NpmAuditAdapter, YarnAuditAdapter, CargoAuditAdapter,
        GovulncheckAdapter, CosignSlsaAdapter, GuardDogAdapter, LicensePolicyAdapter,
        BomctlAdapter, ConftestAdapter, TfsecAdapter, TerrascanAdapter,
        PolarisAdapter, PlutoAdapter, PinactAdapter, CheckmakeAdapter,
        PicklescanAdapter, RuffSecurityAdapter,
    ):
        res = cls().execute(empty_dir, dict(e_ctx))
        assert res.status == "NOT_APPLICABLE"

    # Parser contracts
    assert len(BearerAdapter().parse_output(
        json.dumps({"high": [{"id": "javascript_lang_eval", "title": "Dynamic eval", "filename": "/repo/a.js", "line_number": 3, "cwe_ids": ["95"]}]}),
        "", tmp_path, {}
    )) == 1

    assert len(EslintSecurityAdapter().parse_output(
        json.dumps([{"filePath": "/repo/frontend.js", "messages": [{"ruleId": "security/detect-eval-with-expression", "severity": 2, "message": "eval with expression", "line": 3}]}]),
        "", tmp_path, {}
    )) == 1

    assert len(CppcheckAdapter().parse_output(
        "", "/repo/legacy.c|7|error|bufferAccessOutOfBounds|Buffer overrun", tmp_path, {}
    )) == 1

    assert len(DetectSecretsAdapter().parse_output(
        json.dumps({"results": {"/repo/cfg.py": [{"type": "Secret Keyword", "line_number": 4, "hashed_secret": "abcdef1234567890"}]}}),
        "", tmp_path, {}
    )) == 1

    whispers_parsed = WhispersAdapter().parse_output(
        json.dumps([{"key": "password", "value": "raw-secret-must-not-leak", "file": "/repo/c.yml", "line": 2, "message": "Password", "severity": "HIGH"}]),
        "", tmp_path, {}
    )
    assert len(whispers_parsed) == 1
    assert "raw-secret-must-not-leak" not in whispers_parsed[0].raw_snippet

    assert len(KingfisherAdapter().parse_output(
        json.dumps({"runs": [{"results": [{"ruleId": "kf.aws", "message": {"text": "Found token"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///repo/a.py"}, "region": {"startLine": 5}}}]}]}]}),
        "", tmp_path, {}
    )) == 1

    assert len(NpmAuditAdapter().parse_output(
        json.dumps({"vulnerabilities": {"lodash": {"severity": "high", "range": "<4.17.21", "via": [{"title": "Prototype Pollution", "url": "https://npmjs.com/advisories/1"}]}}}),
        "", tmp_path, {"npm_locks": ["package-lock.json"]}
    )) == 1

    assert len(YarnAuditAdapter().parse_output(
        json.dumps({"type": "auditAdvisory", "data": {"advisory": {"id": 100, "module_name": "minimist", "severity": "high", "title": "Prototype Pollution", "patched_versions": ">=1.2.6"}}}),
        "", tmp_path, {"yarn_lock_rel": "yarn.lock"}
    )) == 1

    assert len(CargoAuditAdapter().parse_output(
        json.dumps({"vulnerabilities": {"list": [{"advisory": {"id": "RUSTSEC-2023-0001", "package": "time", "title": "Segfault"}, "versions": {"patched": [">=0.3.20"]}}]}}),
        "", tmp_path, {"cargo_locks": ["Cargo.lock"]}
    )) == 1

    assert len(GovulncheckAdapter().parse_output(
        '{"osv":{"id":"GO-2024-0001","summary":"HTTP2 DoS"}}\n{"finding":{"osv":"GO-2024-0001"}}',
        "", tmp_path, {"go_mods": ["go.mod"]}
    )) == 1

    assert len(GuardDogAdapter().parse_output(
        json.dumps({"results": [{"dependency": "reqeusts", "result": {"issues": {"code-execution": [{"location": "setup.py"}]}}}]}),
        "", tmp_path, {"guarddog_reqs": ["requirements.txt"]}
    )) == 1

    assert len(ConftestAdapter().parse_output(
        json.dumps([{"filename": "/repo/k8s.yaml", "failures": [{"msg": "Container runs privileged"}]}]),
        "", tmp_path, {}
    )) == 1

    assert len(TfsecAdapter().parse_output(
        json.dumps({"results": [{"long_id": "aws-ec2-no-public-ingress-sgr", "description": "Open SSH", "severity": "CRITICAL", "location": {"filename": "/repo/main.tf", "start_line": 6, "end_line": 11}}]}),
        "", tmp_path, {}
    )) == 1

    assert len(TerrascanAdapter().parse_output(
        json.dumps({"results": {"violations": [{"rule_id": "AC_AWS_001", "description": "S3 unencrypted", "severity": "HIGH", "file": "main.tf", "line": 1}]}}),
        "", tmp_path, {}
    )) == 1

    assert len(PolarisAdapter().parse_output(
        json.dumps({"Results": [{"SourceName": "/repo/k8s.yaml", "PodResult": {"Results": {"hostNetworkSet": {"Success": False, "Severity": "warning", "Message": "Host network should not be configured"}}}}]}),
        "", tmp_path, {"polaris_manifests": ["k8s.yaml"]}
    )) == 1

    assert len(PlutoAdapter().parse_output(
        json.dumps({"items": [{"name": "insecure-api", "filePath": "/repo/k8s-deploy.yaml", "removed": True, "api": {"version": "extensions/v1beta1", "kind": "Deployment", "replacementAPI": "apps/v1"}}]}),
        "", tmp_path, {}
    )) == 1

    assert len(CheckmakeAdapter().parse_output(
        "minphony|1|Missing required phony target clean\n", "", tmp_path, {"makefiles": ["Makefile"]}
    )) == 1

    assert len(PicklescanAdapter().parse_output(
        "ERROR: dangerous import 'posix.system' FOUND -> model.pkl is infected", "", tmp_path, {"pickle_files": ["model.pkl"]}
    )) == 1

    assert len(RuffSecurityAdapter().parse_output(
        json.dumps([{"code": "S605", "message": "Starting a process with a shell", "filename": "/repo/app.py", "location": {"row": 11}, "end_location": {"row": 11}}]),
        "", tmp_path, {}
    )) == 1

    deep_static = get_static_adapters("DEEP")
    assert len(deep_static) >= 45


def test_wave1_live_sandbox_execution_on_tool_matrix():
    _TOOL_IMAGE_CACHE.clear()
    if not (is_docker_sandbox_active() and sandbox_tool_available("ruff")):
        return
    idx = build_repo_file_index(FIXTURE_DIR)
    for adapter in (
        RuffSecurityAdapter(),
        EslintSecurityAdapter(),
        CppcheckAdapter(),
        ConftestAdapter(),
        TfsecAdapter(),
        PolarisAdapter(),
        PlutoAdapter(),
        PinactAdapter(),
        CheckmakeAdapter(),
        CosignSlsaAdapter(),
        LicensePolicyAdapter(),
    ):
        res = adapter.execute(FIXTURE_DIR, {"file_index": idx})
        assert res.status == "COMPLETED", f"{adapter.tool_name} returned {res.status} ({res.error_message})"
        assert len(res.raw_findings) >= 1, f"{adapter.tool_name} produced 0 findings on tool-matrix fixture"
