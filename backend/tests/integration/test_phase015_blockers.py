"""Baseline rejection and orchestration regressions using synthetic data only."""
from contextlib import nullcontext
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError

from app.cli.ci_gate import CiGateEvaluator
from app.core.assessment_execution import UNAVAILABLE_MESSAGE
from app.core.config import settings
from app.main import app
from app.models.models import AuditModel, FindingModel, RepositoryAccessModel, RepositoryModel
from app.reporting.collector import collect_audit_report_data
from app.schemas.enums import ScannerName
from app.scanners.base import ScannerExecutionResult, ScannerMetadata
from app.scanners.osv import OsvScannerAdapter
from app.sandbox import SandboxUnavailableError, get_sandbox_engine
from app.sandbox.hosted_container import HostedContainerSandbox
from app.workers import audit_worker

client = TestClient(app)


def seed_audit(db, *, grant=True):
    repo = RepositoryModel(github_owner="example", github_repo="synthetic", canonical_url="https://github.com/example/synthetic")
    db.add(repo)
    db.flush()
    audit = AuditModel(repository_id=repo.id, session_id=str(uuid4()), scopes=["SECURITY"])
    db.add(audit)
    if grant:
        db.add(RepositoryAccessModel(repository_id=repo.id, session_id=audit.session_id))
    db.commit()
    return audit


@pytest.mark.parametrize("environment", ["development", "production"])
def test_execution_denied_before_upload_queue_import_or_scanner(db_session, monkeypatch, environment):
    audit = seed_audit(db_session)

    def forbidden(*args, **kwargs):
        pytest.fail("Unavailable assessment reached a prohibited operation")

    monkeypatch.setattr(settings, "ENVIRONMENT", environment)
    monkeypatch.setattr(settings, "SANDBOX_BACKEND", "hosted-container")
    from app.sandbox.bubblewrap import BubblewrapSandbox
    probe = Mock(return_value=SimpleNamespace(returncode=0))
    with monkeypatch.context() as installed:
        installed.setattr("app.sandbox.bubblewrap.shutil.which", lambda name: name if name == "bwrap" else None)
        installed.setattr("app.sandbox.bubblewrap.subprocess.run", probe)
        assert BubblewrapSandbox().is_available()
    probe.assert_called_once()
    probe_args = probe.call_args.args[0]
    assert probe_args[0] == "bwrap"
    assert "--unshare-net" in probe_args
    assert "--ro-bind" in probe_args
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setattr("starlette.requests.Request.form", forbidden)
    monkeypatch.setattr("redis.Redis.from_url", forbidden)
    monkeypatch.setattr(audit_worker, "clone_shallow_worktree", forbidden)
    monkeypatch.setattr(audit_worker, "detect_languages_and_frameworks", forbidden)
    monkeypatch.setattr(audit_worker, "GitleaksAdapter", forbidden)

    headers = {"X-Session-ID": audit.session_id}
    response = client.post("/api/v1/audits", json={"repository_id": audit.repository_id}, headers=headers)
    assert response.status_code == 503
    assert response.json()["detail"] == UNAVAILABLE_MESSAGE
    assert client.post("/api/v1/repositories/upload", headers=headers, content=b"inert fixture").status_code == 503

    assert not HostedContainerSandbox().is_available()
    with pytest.raises(SandboxUnavailableError):
        get_sandbox_engine("hosted-container")
    with pytest.raises(SandboxUnavailableError):
        get_sandbox_engine("subprocess-dev")

    audit_worker.execute_import_pipeline(audit.id)
    audit_worker.execute_scan_pipeline(audit.id, Path("unused"))
    db_session.refresh(audit)
    assert audit.status == "FAILED"
    assert [event.state for event in audit.events] == ["UNAVAILABLE"]
    assert audit.tool_runs == []


def test_worker_requires_current_repository_grant(db_session, monkeypatch):
    audit = seed_audit(db_session, grant=False)
    monkeypatch.setattr(audit_worker, "execution_capabilities", lambda: {"static": "AVAILABLE"})
    clone = Mock(side_effect=AssertionError("execution without grant"))
    monkeypatch.setattr(audit_worker, "clone_shallow_worktree", clone)
    audit_worker.execute_import_pipeline(audit.id)
    db_session.refresh(audit)
    assert audit.status == "FAILED"
    clone.assert_not_called()


@pytest.mark.parametrize("dependency, expected", [("none", 200), ("redis", 503), ("worker", 503)])
def test_readiness_keeps_worker_registration_separate(db_session, monkeypatch, dependency, expected):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    redis = Mock()
    if dependency == "redis":
        redis.ping.side_effect = ConnectionError("synthetic unavailable Redis")
    monkeypatch.setattr("redis.Redis.from_url", lambda *args, **kwargs: nullcontext(redis))
    worker = SimpleNamespace(get_state=lambda: "idle", queue_names=lambda: [settings.RQ_QUEUE_NAME])
    monkeypatch.setattr("rq.Worker.all", lambda **kwargs: [] if dependency == "worker" else [worker])
    response = client.get("/api/v1/health")
    assert response.status_code == expected
    body = response.json()
    assert body["assessment_execution"]["status"] == "UNAVAILABLE"
    assert body["assessment_execution"]["capabilities"]["static"] == "UNAVAILABLE"
    assert body["control_plane"] == ("READY" if expected == 200 else "UNAVAILABLE")
    assert client.get("/api/v1/live").status_code == 200
    if expected == 200:
        audit = seed_audit(db_session)
        submit = client.post("/api/v1/audits", json={"repository_id": audit.repository_id}, headers={"X-Session-ID": audit.session_id})
        assert submit.status_code == 503


FACTORIES = (
    ("GitleaksAdapter", "gitleaks"), ("TruffleHogAdapter", "trufflehog"),
    ("SemgrepAdapter", "semgrep"), ("OsvScannerAdapter", "osv-scanner"), ("BanditAdapter", "bandit"),
    ("CustomRulesScanner", "custom"), ("IacConfigScanner", "iac_config"), ("DatabaseStaticScanner", "db_static"),
    ("ApiSecurityScanner", "api_security"), ("AiSecurityScanner", "ai_security"),
)


@pytest.mark.parametrize("outcome, expected", [
    ("EXCEPTION", "FAILED"), ("UNAVAILABLE", "UNAVAILABLE"), ("TIMEOUT", "TIMEOUT"),
    ("MALFORMED", "FAILED"), ("MISSING", "NOT_VERIFIED"), ("SKIPPED", "SKIPPED"),
    ("COMPLETED", "COMPLETED"),
])
def test_worker_reconciles_mandatory_coverage(db_session, monkeypatch, tmp_path, outcome, expected, allow_inert_source_fixture):
    audit = seed_audit(db_session)
    monkeypatch.setattr(audit_worker, "execution_capabilities", lambda: {"static": "AVAILABLE"})
    (tmp_path / "package.json").write_text('{"dependencies":{"alpha":"1.0.0"}}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"":{"dependencies":{"alpha":"1.0.0"}},"node_modules/alpha":{"version":"1.0.0"}}}',
        encoding="utf-8",
    )
    monkeypatch.setattr(audit_worker, "detect_languages_and_frameworks", lambda path: (["Python"], []))
    record = audit_worker._record_component
    if outcome == "MISSING":
        def omit_one(db, audit_id, component, status, **kwargs):
            if component != "gitleaks":
                record(db, audit_id, component, status, **kwargs)
        monkeypatch.setattr(audit_worker, "_record_component", omit_one)

    for factory, component in FACTORIES:
        # Registered built-ins retain their own declared component identities.
        name = ScannerName(component) if component in {"gitleaks", "semgrep", "osv-scanner", "bandit"} else ScannerName.CUSTOM
        state = outcome if component == "gitleaks" else "COMPLETED"
        execute = Mock(return_value=ScannerExecutionResult(name, "fixture", state, 1, source_tool=component))
        if state == "EXCEPTION":
            execute.side_effect = RuntimeError("synthetic adapter exception")
        elif state == "MALFORMED":
            execute.return_value = {"status": "COMPLETED"}
        elif state == "MISSING":
            execute.return_value.status = "COMPLETED"
        adapter = SimpleNamespace(
            tool_name=component, metadata=lambda name=name: ScannerMetadata(name, "fixture", "fixture", []),
            supports=lambda *args: True, prepare=lambda path: {}, execute=execute,
        )
        monkeypatch.setattr(audit_worker, factory, lambda adapter=adapter: adapter)

    audit_worker.execute_scan_pipeline(audit.id, worktree_dir=tmp_path)
    db_session.refresh(audit)
    assert audit.coverage_json["mandatory_coverage"]["components"]["gitleaks"] == expected
    assert audit.coverage_json["mandatory_coverage"]["components"]["sbom"] == "COMPLETED"
    component, = audit.sbom_components
    assert (component.audit_id, component.name, component.version) == (audit.id, "alpha", "1.0.0")

    assert audit.status == ("COMPLETED" if outcome == "COMPLETED" else "PARTIAL")
    gitleaks_runs = [run for run in audit.tool_runs if run.tool == "gitleaks"]
    assert [run.exit_status for run in gitleaks_runs] == ([] if outcome == "MISSING" else [expected])
    result = CiGateEvaluator.evaluate(audit.id, db=db_session)
    assert result["passed"] == (outcome == "COMPLETED")
    assert result["total_findings"] == 0
    if outcome == "COMPLETED":
        audit.coverage_json = {}
        db_session.commit()
        assert not CiGateEvaluator.evaluate(audit.id, db=db_session)["passed"]


@pytest.mark.parametrize("case, external", [
    ("missing", "UNAVAILABLE"), ("tampered", "UNAVAILABLE"), ("exit", "FAILED"),
    ("invalid", "NOT_VERIFIED"), ("timeout", "TIMEOUT"), ("valid", "COMPLETED"),
])
def test_osv_fallback_provenance(monkeypatch, tmp_path, case, external):
    lock = tmp_path / "requirements.txt"
    lock.write_text("example==1.0", encoding="utf-8")
    binary = None if case in {"missing", "tampered"} else "verified-fixture"
    if case == "tampered":
        import json
        from app.core import tools

        path = tmp_path / "osv-scanner"
        path.write_bytes(b"changed synthetic artifact")
        path.chmod(0o700)
        digest = "a" * 64
        (tmp_path / "tools.lock").write_text(f"tools: {{osv-scanner: {{sha256: '{digest}'}}}}", encoding="utf-8")
        (tmp_path / ".osv-scanner.verified.json").write_text(
            json.dumps({"artifact_sha256": digest, "executable_sha256": "b" * 64}), encoding="utf-8"
        )
        monkeypatch.setattr(tools, "BACKEND_DIR", tmp_path)
        monkeypatch.setattr(tools, "BIN_DIR", tmp_path)
        assert tools.find_cli_tool("osv-scanner") is None
    else:
        monkeypatch.setattr("app.scanners.osv.find_cli_tool", lambda name: binary)
    code = {"exit": 2, "timeout": 124}.get(case, 0)
    stdout = "{}" if case == "invalid" else '{"results":[]}'
    execute = Mock(return_value=(code, stdout, "", 1))
    monkeypatch.setattr("app.scanners.osv.execute_sandboxed_command", execute)
    result = OsvScannerAdapter().execute(tmp_path, {"lockfiles": [lock]})
    assert result.external_status == external
    assert result.version == "unknown"
    assert result.fallback == (case != "valid")
    assert result.scanner == (ScannerName.OSV_SCANNER if case == "valid" else ScannerName.BUILTIN_DEPENDENCY_ADVISORIES)
    assert result.status == ("COMPLETED" if case == "valid" else "NOT_VERIFIED")
    assert execute.call_count == (0 if binary is None else 1)


def test_historical_api_and_report_keep_unknown_metadata(db_session):
    audit = seed_audit(db_session)
    finding = FindingModel(
        audit_id=audit.id, fingerprint="fixture", scanner_name="unsupported", scanner_version="",
        rule_id="fixture", category="dependency", severity="LOW", confidence="ambiguous", title="Historical fixture",
        description="Synthetic evidence", file_path="fixture.txt", start_line=1, end_line=1,
    )
    db_session.add(finding)
    db_session.commit()
    headers = {"X-Session-ID": audit.session_id}
    detail = client.get(f"/api/v1/findings/{finding.id}", headers=headers).json()
    listing = client.get(f"/api/v1/audits/{audit.id}/security/findings", headers=headers).json()
    report = collect_audit_report_data(audit.id, db_session)
    for view in (detail, listing["items"][0], report["findings"][0]):
        assert view["evidence_status"] == "REASSESSMENT_REQUIRED"
        assert view["scanner_name"] is None
        assert view["scanner_version"] is None
        assert view["confidence"] is None

    sarif = json.loads(client.get(f"/api/v1/audits/{audit.id}/sarif", headers=headers).text)["runs"][0]
    assert sarif["properties"]["evidenceStatus"] == "REASSESSMENT_REQUIRED"
    assert "Historical evidence" in sarif["properties"]["evidenceNotice"]
    assert sarif["results"][0]["properties"] == {
        "scanner": "unknown", "scannerVersion": "unknown", "confidence": "unknown",
    }
    markdown = client.get(f"/api/v1/audits/{audit.id}/markdown", headers=headers)
    assert markdown.status_code == 200
    assert "Historical evidence" in markdown.text


@pytest.mark.parametrize("adapter_name, scanner", [
    ("gitleaks", ScannerName.GITLEAKS),
    ("semgrep", ScannerName.SEMGREP),
    ("bandit", ScannerName.BANDIT),
])
def test_scanner_parser_rejects_false_clean_results(adapter_name, scanner, tmp_path):
    import importlib

    module = importlib.import_module(f"app.scanners.{adapter_name}")
    adapter_class = {"gitleaks": "GitleaksAdapter", "semgrep": "SemgrepAdapter", "bandit": "BanditAdapter"}[adapter_name]
    adapter = getattr(module, adapter_class)()
    report_key = "report_path" if adapter_name == "gitleaks" else "report_file"
    for filename, contents, expected in (("missing", None, "MISSING_REPORT"), ("bad.json", "{}", "MALFORMED_REPORT")):
        report = tmp_path / filename
        if contents is not None:
            report.write_text(contents, encoding="utf-8")
        result = ScannerExecutionResult(scanner, "fixture", "COMPLETED", 1)
        assert adapter.parse(result, **{report_key: report}, worktree_dir=tmp_path) == []
        assert result.status == "NOT_VERIFIED"
        assert result.error_code == expected
