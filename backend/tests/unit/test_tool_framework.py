"""Unit tests for Wave 0 sandbox, adapter bases, intensity plumbing, and 105-tool catalog."""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.main import app
from app.sandbox.docker import DockerSandbox
from app.scanners import runner
from app.scanners.base import RawFinding
from app.scanners.extended_tools import (
    BuiltinAnalyzerBase,
    JsonLinesCliAdapter,
    SarifCliAdapter,
    _CliScannerBase,
    build_repo_file_index,
)
from app.scanners.tool_catalog import (
    TOOL_CATALOG,
    catalog_status,
    get_static_adapters,
    normalize_intensity,
)
from app.schemas.audit import AuditCreate
from app.schemas.enums import Confidence, Severity


def test_docker_build_container_cmd_defaults_and_overrides(tmp_path, monkeypatch):
    sandbox = DockerSandbox()
    sandbox._binary = "docker"
    default_cmd = sandbox.build_container_cmd(["trivy", "--version"], tmp_path)
    assert "--tmpfs" in default_cmd
    assert "/tmp:rw,noexec,nosuid,size=100m" in default_cmd
    assert not any(arg.startswith("--shm-size") for arg in default_cmd)

    monkeypatch.setenv("API_TOKEN_SECRET", "super-secret-value-never-on-argv")
    override_cmd = sandbox.build_container_cmd(
        ["zap.sh", "-cmd"],
        tmp_path,
        image="securescan-zap:local",
        limits_override={
            "tmpfs_exec": True,
            "tmpfs_size": "256m",
            "shm_size": "512m",
            "extra_tmpfs": ["/zap/wrk"],
            "cache_volume": "securescan-cache:/cache:ro",
            "env_passthrough": ["API_TOKEN_SECRET", "BAD=INJECT"],
            "network": "bridge",
        },
    )
    joined = " ".join(override_cmd)
    assert "super-secret-value-never-on-argv" not in joined
    assert "/tmp:rw,exec,nosuid,size=256m" in override_cmd
    assert "--shm-size=512m" in override_cmd
    assert "/zap/wrk:rw,noexec,nosuid,size=128m" in override_cmd
    assert "securescan-cache:/cache:ro" in override_cmd
    assert "API_TOKEN_SECRET" in override_cmd
    assert "BAD=INJECT" not in joined
    assert "securescan-zap:local" in override_cmd


def test_runner_image_available_and_per_image_cache(monkeypatch):
    monkeypatch.setattr(runner, "is_docker_sandbox_active", lambda: True)
    monkeypatch.setattr(runner.shutil, "which", lambda name: "docker")
    runner._IMAGE_INSPECT_CACHE.clear()
    runner._TOOL_IMAGE_CACHE.clear()

    seen_cmds = []

    class DummyCompleted:
        def __init__(self, rc):
            self.returncode = rc

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        if "image" in cmd and "inspect" in cmd:
            return DummyCompleted(0 if cmd[-1] == "securescan-good:local" else 1)
        return DummyCompleted(0 if "securescan-good:local" in cmd else 1)

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    assert runner.image_available("securescan-good:local") is True
    assert runner.image_available("securescan-missing:local") is False
    assert runner.sandbox_tool_available("trivy", image="securescan-good:local") is True
    assert runner.sandbox_tool_available("trivy", image="securescan-missing:local") is False


def test_cli_scanner_gate_order(tmp_path, monkeypatch):
    monkeypatch.setattr("app.scanners.extended_tools.is_docker_sandbox_active", lambda: False)
    monkeypatch.setattr("app.scanners.extended_tools.find_cli_tool", lambda name: None)

    class ActiveTool(_CliScannerBase):
        tool_name = "active-probe"
        binary_name = "probe"
        requires_verified_target = True
        required_env = ("REQUIRED_TEST_TOKEN",)
        applicable = True

        def is_applicable(self, worktree_dir, context):
            return self.applicable

        def build_command(self, cli_bin, in_docker, worktree_dir, context):
            return [cli_bin]

    tool = ActiveTool()
    # Gate 1: requires_verified_target before applicability/credentials/CLI
    res1 = tool.execute(tmp_path, {"target_verified": False})
    assert res1.status == "NOT_APPLICABLE"
    assert res1.error_code == "TARGET_NOT_VERIFIED"

    # Gate 2: applicability before credentials/CLI
    tool.applicable = False
    res2 = tool.execute(tmp_path, {"target_verified": True})
    assert res2.status == "NOT_APPLICABLE"
    assert res2.error_code == "APPLICABLE_FILES_ABSENT"

    # Gate 3: missing required_env before missing binary
    tool.applicable = True
    monkeypatch.delenv("REQUIRED_TEST_TOKEN", raising=False)
    res3 = tool.execute(tmp_path, {"target_verified": True})
    assert res3.status == "NOT_VERIFIED"
    assert res3.error_code == "CREDENTIALS_NOT_CONFIGURED"

    # Gate 4: missing CLI when env is present
    monkeypatch.setenv("REQUIRED_TEST_TOKEN", "configured-token")
    res4 = tool.execute(tmp_path, {"target_verified": True})
    assert res4.status == "NOT_VERIFIED"
    assert res4.error_code == "MISSING_CLI"


def test_sarif_jsonl_and_builtin_adapters(tmp_path):
    class SampleSarif(SarifCliAdapter):
        tool_name = "sample-sarif"
        binary_name = "sample"

    sarif_doc = {
        "runs": [{
            "tool": {"driver": {"rules": [{"id": "R1", "properties": {"security-severity": "9.1", "tags": ["CWE-89"]}}]}},
            "results": [{
                "ruleId": "R1",
                "message": {"text": "SQL injection risk"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "file:///repo/app/db.py"},
                    "region": {"startLine": 12, "endLine": 14, "snippet": {"text": "cursor.execute(q)"}},
                }}],
            }],
        }]
    }
    sarif_findings = SampleSarif().parse_sarif(sarif_doc, tmp_path)
    assert len(sarif_findings) == 1
    assert sarif_findings[0].rule_id == "sample-sarif.R1"
    assert sarif_findings[0].severity == Severity.CRITICAL
    assert sarif_findings[0].file_path == "app/db.py"
    assert "CWE-89" in sarif_findings[0].cwe_ids

    class SampleJsonl(JsonLinesCliAdapter):
        tool_name = "sample-jsonl"

        def parse_records(self, records, worktree_dir, context):
            return [
                RawFinding(
                    rule_id=f"jl.{r['id']}",
                    title=r["title"],
                    description=r["title"],
                    category="secrets",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file_path="a.py",
                    start_line=1,
                    end_line=1,
                    raw_snippet="x",
                )
                for r in records
            ]

    jl_out = "banner line\n" + json.dumps({"id": "1", "title": "Found item"}) + "\nnot-json\n"
    jl_findings = SampleJsonl().parse_output(jl_out, "", tmp_path, {})
    assert len(jl_findings) == 1
    assert jl_findings[0].rule_id == "jl.1"

    class SampleBuiltin(BuiltinAnalyzerBase):
        tool_name = "sample-builtin"

        def analyze(self, worktree_dir, context):
            return [
                RawFinding(
                    rule_id="bi.1",
                    title="Builtin check",
                    description="token AWS AKIAIOSFODNN7EXAMPLE found",
                    category="secrets",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    file_path="config.yml",
                    start_line=1,
                    end_line=1,
                    raw_snippet="aws_access_key_id=AKIAIOSFODNN7EXAMPLE",
                )
            ]

    b_res = SampleBuiltin().execute(tmp_path, {})
    assert b_res.status == "COMPLETED"
    assert b_res.version == "built-in-1.0.0"
    assert "AKIAIOSFODNN7EXAMPLE" not in b_res.raw_findings[0].raw_snippet


def test_file_index_catalog_intensity_and_api(tmp_path):
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "skip.js").write_text("x=1", encoding="utf-8")
    idx = build_repo_file_index(tmp_path)
    assert any(p.name == "app.py" for p in idx)
    assert not any(p.name == "skip.js" for p in idx)

    assert len(TOOL_CATALOG) == 105
    assert [e.roadmap_number for e in TOOL_CATALOG] == list(range(1, 106))
    assert normalize_intensity("deep") == "DEEP"
    assert normalize_intensity("invalid") == "STANDARD"

    quick = get_static_adapters("QUICK")
    std = get_static_adapters("STANDARD")
    assert len(quick) < len(std)

    payload = AuditCreate(intensity="DEEP")
    assert payload.intensity == "DEEP"

    status = catalog_status()
    assert status["total"] == 105
    client = TestClient(app)
    unauth = client.get("/api/v1/tools/catalog")
    assert unauth.status_code == 401
    resp = client.get("/api/v1/tools/catalog", headers={"X-Session-ID": str(uuid.uuid4())})
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 105
    assert "LIVE" in body["counts"]
