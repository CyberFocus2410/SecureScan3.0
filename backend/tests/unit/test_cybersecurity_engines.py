"""Unit tests for WO-08 Cybersecurity Engines (E06-E08, E10-E12, E14, E15)."""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
from starlette.testclient import TestClient

from app.authz.auth_session import AuthRoleSession
from app.core.errors import ConsentRequiredError, SSRFBlockedError, TargetNotVerifiedError
from app.core.security import assert_no_raw_secret
from app.evidence.correlator import check_provenance_coverage
from app.evidence.schemas import EvidenceState
from app.execution.engine_registry import EngineRegistry, EngineState
from app.scanners import (
    AiSecurityScanner,
    AuthzBolaAdapter,
    BanditAdapter,
    CheckovAdapter,
    CustomAstAdapter,
    CustomRulesScanner,
    DomainTransportAdapter,
    GitleaksAdapter,
    GrypeAdapter,
    HadolintAdapter,
    IacConfigScanner,
    OsvScannerAdapter,
    PromptfooAdapter,
    SemgrepAdapter,
    SyftAdapter,
    TrivyAdapter,
    TruffleHogAdapter,
    ZapAdapter,
)

pytestmark = pytest.mark.security_engines

ROOT_DIR = Path(__file__).resolve().parents[3]
FIXTURES_DIR = ROOT_DIR / "fixtures"

ALL_WO08_ADAPTER_SPECS = (
    ("E06", "semgrep", SemgrepAdapter),
    ("E06", "bandit", BanditAdapter),
    ("E06", "custom", CustomRulesScanner),
    ("E07", "zap", ZapAdapter),
    ("E08", "authz_bola", AuthzBolaAdapter),
    ("E10", "gitleaks", GitleaksAdapter),
    ("E10", "trufflehog", TruffleHogAdapter),
    ("E11", "osv-scanner", OsvScannerAdapter),
    ("E11", "grype", GrypeAdapter),
    ("E11", "syft", SyftAdapter),
    ("E11", "trivy", TrivyAdapter),
    ("E12", "checkov", CheckovAdapter),
    ("E12", "hadolint", HadolintAdapter),
    ("E12", "iac_config", IacConfigScanner),
    ("E14", "domain_transport", DomainTransportAdapter),
    ("E15", "ai_security", AiSecurityScanner),
    ("E15", "promptfoo", PromptfooAdapter),
)

CLI_ADAPTERS = (
    SemgrepAdapter,
    BanditAdapter,
    GitleaksAdapter,
    TruffleHogAdapter,
    OsvScannerAdapter,
    GrypeAdapter,
    SyftAdapter,
    TrivyAdapter,
    CheckovAdapter,
    HadolintAdapter,
    ZapAdapter,
    PromptfooAdapter,
)


def _ctx() -> dict[str, str]:
    return {
        "organization_id": "org-wo08",
        "project_id": "proj-wo08",
        "scan_id": "scan-wo08",
        "asset_id": "asset-wo08",
        "repo_revision": "1ed2101",
    }


def _active_registry(tmp_path: Path, engine_id: str) -> EngineRegistry:
    reg_copy = tmp_path / "registry.json"
    shutil.copyfile(EngineRegistry().path, reg_copy)
    reg = EngineRegistry(reg_copy)
    reg.set_state(engine_id, EngineState.ACTIVE)
    return reg


@pytest.mark.parametrize("engine_id,tool_name,adapter_cls", ALL_WO08_ADAPTER_SPECS)
def test_wo08_adapter_declares_required_metadata(engine_id: str, tool_name: str, adapter_cls) -> None:
    adapter = adapter_cls()
    assert adapter.engine_id == engine_id
    assert adapter.tool_name == tool_name
    assert isinstance(adapter.version, str) and adapter.version.strip() != ""
    assert isinstance(adapter.timeout_seconds, int) and adapter.timeout_seconds > 0
    assert adapter.failure_semantics["crash"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["timeout"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["malformed_output"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["tool_missing"] == EvidenceState.NOT_VERIFIED.value
    desc = adapter.capability_descriptor()
    assert desc["engine_id"] == engine_id
    assert desc["tool_name"] == tool_name
    assert CustomAstAdapter is CustomRulesScanner


def test_default_registry_blocks_live_execution_and_reports_honest_states(tmp_path: Path) -> None:
    reg = EngineRegistry()
    # Verified local engines must not be prematurely marked ACTIVE in default registry
    for eid in ("E06", "E10", "E11", "E12", "E15"):
        assert reg.get(eid).state == EngineState.VERIFIED
        assert not reg.is_runnable(eid)
    assert reg.get("E07").state == EngineState.UNAVAILABLE
    assert reg.get("E08").state == EngineState.FIXTURE_ONLY
    assert reg.get("E14").state == EngineState.UNAVAILABLE

    # Live execution on default registry is refused with NOT_VERIFIED (never Pass)
    semgrep_res = SemgrepAdapter().execute_canonical(tmp_path, registry=reg, allow_fixture_fallback=False, **_ctx())
    assert semgrep_res.evidence_state == EvidenceState.NOT_VERIFIED
    assert semgrep_res.evidence_state != EvidenceState.PASS

    grype_res = GrypeAdapter().execute_canonical(tmp_path, registry=reg, **_ctx())
    assert grype_res.evidence_state == EvidenceState.NOT_VERIFIED


@pytest.mark.parametrize("adapter_cls", CLI_ADAPTERS)
def test_missing_external_binary_returns_not_verified_never_pass(
    tmp_path: Path, monkeypatch, adapter_cls
) -> None:
    """Even when EngineRegistry is active, missing CLI binaries return NOT_VERIFIED, never Pass."""
    adapter = adapter_cls()
    reg = _active_registry(tmp_path, adapter.engine_id)
    (tmp_path / "requirements.txt").write_text("fastapi==0.111.0\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")
    (tmp_path / "promptfooconfig.yaml").write_text("prompts: ['hi']\n", encoding="utf-8")

    monkeypatch.setattr("app.core.tools.find_cli_tool", lambda _: None)
    for mod in (
        "app.scanners.semgrep",
        "app.scanners.bandit",
        "app.scanners.gitleaks",
        "app.scanners.trufflehog",
        "app.scanners.osv",
        "app.scanners.supply_chain",
        "app.scanners.iac_adapters",
        "app.scanners.dast_zap",
        "app.scanners.promptfoo",
    ):
        monkeypatch.setattr(f"{mod}.find_cli_tool", lambda _: None, raising=False)
    monkeypatch.setattr(BanditAdapter, "_resolve_bandit_cmd", staticmethod(lambda: None))
    monkeypatch.setattr(CheckovAdapter, "_resolve_checkov_cmd", staticmethod(lambda: None))

    if adapter_cls is ZapAdapter:
        res = adapter.execute_canonical(
            tmp_path,
            target_url="https://example.com",
            target_verified=True,
            consent_recorded=True,
            registry=reg,
            **_ctx(),
        )
    else:
        res = adapter.execute_canonical(tmp_path, registry=reg, **_ctx())
    assert res.evidence_state == EvidenceState.NOT_VERIFIED
    assert res.evidence_state != EvidenceState.PASS


@pytest.mark.parametrize("engine_id,tool_name,adapter_cls", ALL_WO08_ADAPTER_SPECS)
def test_every_adapter_maps_crash_timeout_malformed_to_error(engine_id: str, tool_name: str, adapter_cls) -> None:
    """Every adapter normalizer strictly maps crash, timeout, and malformed output to EvidenceState.ERROR."""
    adapter = adapter_cls()

    res_crash = adapter.normalize_canonical(
        "{}",
        exit_code=2,
        status="FAILED",
        error_message="segfault",
        **_ctx(),
    )
    assert res_crash.evidence_state == EvidenceState.ERROR
    assert res_crash.evidence_state != EvidenceState.PASS

    res_timeout = adapter.normalize_canonical(
        None,
        exit_code=124,
        status="TIMEOUT",
        error_message="execution timed out",
        **_ctx(),
    )
    assert res_timeout.evidence_state == EvidenceState.ERROR
    assert res_timeout.evidence_state != EvidenceState.PASS

    for bad_payload in ("{malformed-json", "", "[]", "{}"):
        if bad_payload == "[]" and tool_name in ("gitleaks", "trufflehog", "custom", "iac_config", "ai_security", "hadolint"):
            continue
        if bad_payload == "{}" and tool_name not in ("custom", "iac_config", "ai_security"):
            continue
        res_bad = adapter.normalize_canonical(
            bad_payload,
            exit_code=0,
            status="COMPLETED",
            **_ctx(),
        )
        assert res_bad.evidence_state == EvidenceState.ERROR
        assert res_bad.evidence_state != EvidenceState.PASS


@pytest.mark.parametrize("adapter_cls", CLI_ADAPTERS)
@pytest.mark.parametrize("failure_mode", ["timeout_exc", "crash_exc", "exit_2", "malformed_json"])
def test_cli_adapter_execution_failures_map_to_error(
    tmp_path: Path, monkeypatch, adapter_cls, failure_mode: str
) -> None:
    """Live CLI execution failures (timeout, crash, non-zero exit, malformed JSON) map to ERROR."""
    adapter = adapter_cls()
    reg = _active_registry(tmp_path, adapter.engine_id)
    (tmp_path / "requirements.txt").write_text("fastapi==0.111.0\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")
    (tmp_path / "promptfooconfig.yaml").write_text("prompts: ['hi']\n", encoding="utf-8")

    for mod in (
        "app.scanners.semgrep",
        "app.scanners.bandit",
        "app.scanners.gitleaks",
        "app.scanners.trufflehog",
        "app.scanners.osv",
        "app.scanners.supply_chain",
        "app.scanners.iac_adapters",
        "app.scanners.dast_zap",
        "app.scanners.promptfoo",
    ):
        monkeypatch.setattr(f"{mod}.find_cli_tool", lambda name: f"/fake/bin/{name}", raising=False)
    monkeypatch.setattr(BanditAdapter, "_resolve_bandit_cmd", staticmethod(lambda: ["/fake/bin/bandit"]))
    monkeypatch.setattr(CheckovAdapter, "_resolve_checkov_cmd", staticmethod(lambda: ["/fake/bin/checkov"]))

    def fake_exec(cmd, worktree_dir, timeout_seconds=None):
        if failure_mode == "timeout_exc":
            raise TimeoutError("timed out after limit")
        if failure_mode == "crash_exc":
            raise RuntimeError("subprocess killed SIGSEGV")
        if failure_mode == "exit_2":
            return (2, "", "fatal scanner error", 10)
        return (0, "{not-valid-json", "", 10)

    for mod in (
        "app.scanners.semgrep",
        "app.scanners.bandit",
        "app.scanners.gitleaks",
        "app.scanners.trufflehog",
        "app.scanners.osv",
        "app.scanners.supply_chain",
        "app.scanners.iac_adapters",
        "app.scanners.dast_zap",
        "app.scanners.promptfoo",
    ):
        monkeypatch.setattr(f"{mod}.execute_sandboxed_command", fake_exec, raising=False)

    if adapter_cls is ZapAdapter:
        res = adapter.execute_canonical(
            tmp_path,
            target_url="https://example.com",
            target_verified=True,
            consent_recorded=True,
            registry=reg,
            **_ctx(),
        )
    else:
        res = adapter.execute_canonical(tmp_path, registry=reg, **_ctx())

    assert res.evidence_state == EvidenceState.ERROR
    assert res.evidence_state != EvidenceState.PASS
    assert len(res.errors) >= 1


def test_secret_redaction_proof_across_secrets_sast_iac_and_ai() -> None:
    """Raw secrets never appear in CanonicalFindings, Observations, or EvidenceReferences."""
    secrets = {
        "aws": "AKIA" + "IOSFODNN7EXAMPLE9999",
        "github": "ghp_" + "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwXyZ",
        "slack": "xoxb-" + "123456789012-1234567890123-abcdefGHIJKLmnopQRST",
        "stripe": "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz123456",
        "db_url": "postgresql://admin:" + "Sup3rS3cretPass99!@db.internal:5432/prod",
        "openai": "sk-proj-" + "fakekeyseededforllmtestingonlynotarealkey12345678",
        "kv_pass": "insecure_dev_secret_key_12345",
    }

    # 1. Gitleaks JSON payload
    gl_payload = json.dumps(
        [
            {
                "RuleID": "aws-access-token",
                "Description": f"AWS key {secrets['aws']} found",
                "File": "config/aws.py",
                "StartLine": 4,
                "EndLine": 4,
                "Match": f"AWS_ACCESS_KEY_ID = '{secrets['aws']}'",
                "Secret": secrets["aws"],
            },
            {
                "RuleID": "github-pat",
                "Description": "GitHub PAT",
                "File": "config/gh.py",
                "StartLine": 2,
                "EndLine": 2,
                "Match": f"GITHUB_TOKEN = '{secrets['github']}'",
                "Secret": secrets["github"],
            },
        ]
    )
    gl_res = GitleaksAdapter().normalize_canonical(gl_payload, **_ctx())
    assert gl_res.evidence_state == EvidenceState.FAIL
    assert len(gl_res.findings) == 2

    # 2. TruffleHog JSONL payload
    th_payload = "\n".join(
        [
            json.dumps(
                {
                    "DetectorName": "Slack",
                    "Verified": False,
                    "Raw": secrets["slack"],
                    "SourceMetadata": {"Data": {"Filesystem": {"file": "bot.py", "line": 7}}},
                }
            ),
            json.dumps(
                {
                    "DetectorName": "Postgres",
                    "Verified": True,
                    "Raw": secrets["db_url"],
                    "SourceMetadata": {"Data": {"Filesystem": {"file": "db.py", "line": 3}}},
                }
            ),
        ]
    )
    th_res = TruffleHogAdapter().normalize_canonical(th_payload, **_ctx())
    assert th_res.evidence_state == EvidenceState.FAIL
    assert len(th_res.findings) == 2

    # 3. Bandit SAST payload containing raw password & stripe secret in code/issue_text
    bandit_payload = json.dumps(
        {
            "results": [
                {
                    "test_id": "B105",
                    "test_name": "hardcoded_password_string",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                    "issue_text": f"Possible hardcoded password: '{secrets['kv_pass']}'",
                    "filename": "settings.py",
                    "line_number": 3,
                    "code": f"SECRET_KEY = '{secrets['kv_pass']}'\nSTRIPE_KEY = '{secrets['stripe']}'",
                    "issue_cwe": {"id": 259},
                }
            ]
        }
    )
    bandit_res = BanditAdapter().normalize_canonical(bandit_payload, **_ctx())
    assert bandit_res.evidence_state == EvidenceState.FAIL

    # 4. Semgrep SAST payload containing OpenAI key
    semgrep_payload = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.hardcoded-key",
                    "path": "ai_client.py",
                    "start": {"line": 5},
                    "end": {"line": 5},
                    "extra": {
                        "message": f"Hardcoded key {secrets['openai']}",
                        "severity": "ERROR",
                        "lines": f"OPENAI_KEY = '{secrets['openai']}'",
                        "metadata": {"cwe": ["CWE-798"]},
                    },
                }
            ]
        }
    )
    semgrep_res = SemgrepAdapter().normalize_canonical(semgrep_payload, **_ctx())
    assert semgrep_res.evidence_state == EvidenceState.FAIL

    # Assert zero raw secrets across ALL outputs and presence of [REDACTED: markers
    for norm_res in (gl_res, th_res, bandit_res, semgrep_res):
        serialized = norm_res.model_dump()
        for raw_secret in secrets.values():
            assert_no_raw_secret(serialized, raw_secret)
        excerpts = [ref.redacted_excerpt for f in norm_res.findings for ref in f.evidence_references]
        assert any("[REDACTED:" in ex for ex in excerpts)


def test_real_bandit_and_checkov_on_fixtures_with_redaction(tmp_path: Path) -> None:
    """Run real installed Bandit (1.8.0) and Checkov (3.2.355) on repo fixtures."""
    # Real Bandit on vulnerable-python-api
    reg_e06 = _active_registry(tmp_path, "E06")
    bandit_res = BanditAdapter().execute_canonical(
        FIXTURES_DIR / "vulnerable-python-api",
        registry=reg_e06,
        **_ctx(),
    )
    assert bandit_res.evidence_state == EvidenceState.FAIL
    bandit_rules = {f.rule_id for f in bandit_res.findings}
    assert "B608" in bandit_rules
    assert "B105" in bandit_rules
    # Verify raw secrets from vulnerable-python-api/backend/config/settings.py are redacted
    dumped = bandit_res.model_dump()
    for secret_val in (
        "insecure_dev_secret_key_12345",
        "AKIAIOSFODNN7EXAMPLEFAKETOKEN",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "postgresql://user:pass@localhost:5432/app",
    ):
        assert_no_raw_secret(dumped, secret_val)

    # Real Checkov on insecure-iac
    reg_e12 = _active_registry(tmp_path, "E12")
    checkov_res = CheckovAdapter().execute_canonical(
        FIXTURES_DIR / "insecure-iac",
        registry=reg_e12,
        **_ctx(),
    )
    assert checkov_res.evidence_state == EvidenceState.FAIL
    assert len(checkov_res.findings) >= 1
    assert check_provenance_coverage(checkov_res.findings).coverage_ratio == 1.0


def test_zap_and_domain_transport_ownership_consent_and_ssrf_refusals(tmp_path: Path) -> None:
    """ZAP and DomainTransport strictly refuse unverified targets, missing consent, and SSRF destinations."""
    zap = ZapAdapter()
    reg_e07 = _active_registry(tmp_path, "E07")

    # 1. ZAP refuses unverified ownership
    res_unverified = zap.execute_canonical(
        tmp_path,
        target_url="https://example.com",
        target_verified=False,
        consent_recorded=True,
        registry=reg_e07,
        **_ctx(),
    )
    assert res_unverified.evidence_state == EvidenceState.NOT_VERIFIED

    # 2. ZAP refuses missing consent
    res_no_consent = zap.execute_canonical(
        tmp_path,
        target_url="https://example.com",
        target_verified=True,
        consent_recorded=False,
        registry=reg_e07,
        **_ctx(),
    )
    assert res_no_consent.evidence_state == EvidenceState.NOT_VERIFIED

    with pytest.raises(TargetNotVerifiedError):
        zap.execute_canonical(
            tmp_path,
            target_url="https://example.com",
            target_verified=False,
            consent_recorded=True,
            raise_on_refusal=True,
            registry=reg_e07,
            **_ctx(),
        )
    with pytest.raises(ConsentRequiredError):
        zap.execute_canonical(
            tmp_path,
            target_url="https://example.com",
            target_verified=True,
            consent_recorded=False,
            raise_on_refusal=True,
            registry=reg_e07,
            **_ctx(),
        )
    with pytest.raises(SSRFBlockedError):
        zap.execute_canonical(
            tmp_path,
            target_url="http://169.254.169.254/latest/meta-data",
            target_verified=True,
            consent_recorded=True,
            raise_on_refusal=True,
            registry=reg_e07,
            **_ctx(),
        )

    # 3. DomainTransport refuses unverified/unconsented/SSRF
    dt = DomainTransportAdapter()
    reg_e14 = _active_registry(tmp_path, "E14")
    assert (
        dt.execute_canonical(
            tmp_path,
            target_url="https://example.com",
            target_verified=False,
            consent_recorded=True,
            registry=reg_e14,
            **_ctx(),
        ).evidence_state
        == EvidenceState.NOT_VERIFIED
    )
    assert (
        dt.execute_canonical(
            tmp_path,
            target_url="https://example.com",
            target_verified=True,
            consent_recorded=False,
            registry=reg_e14,
            **_ctx(),
        ).evidence_state
        == EvidenceState.NOT_VERIFIED
    )
    assert (
        dt.execute_canonical(
            tmp_path,
            target_url="http://127.0.0.1:8080",
            target_verified=True,
            consent_recorded=True,
            registry=reg_e14,
            **_ctx(),
        ).evidence_state
        == EvidenceState.NOT_VERIFIED
    )

    # 4. DomainTransport verified+consented fixture checks TLS/DNS/headers
    dt_res = dt.execute_canonical(
        tmp_path,
        target_url="http://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        response_headers={"Server": "nginx/1.18.0", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
        dns_records={"TXT": ["v=spf1 +all"], "DMARC": [], "CAA": []},
        **_ctx(),
    )
    assert dt_res.evidence_state == EvidenceState.FAIL
    dt_rules = {f.rule_id for f in dt_res.findings}
    assert "dast-tls-plaintext-http" in dt_rules
    assert "dast-cors-wildcard-with-credentials" in dt_rules
    assert "dns-permissive-spf-all" in dt_rules
    assert "dns-missing-dmarc" in dt_rules
    assert "dns-missing-caa" in dt_rules


def test_authz_bola_two_owned_accounts_and_refusal_gates(tmp_path: Path) -> None:
    """AuthzBolaAdapter refuses unverified/unconsented/single-account runs and detects BOLA on two-account fixtures."""
    adapter = AuthzBolaAdapter()
    reg_e08 = _active_registry(tmp_path, "E08")
    acct_a = AuthRoleSession("user_a", "BEARER", "test_token_a_wo08", user_id="user-a")
    acct_b = AuthRoleSession("user_b", "BEARER", "test_token_b_wo08", user_id="user-b")
    routes = [
        {"method": "GET", "path": "/api/v1/profile"},
        {"method": "GET", "path": "/api/v1/documents/{id}", "user_b_object_id": "doc-user-b-1"},
        {"method": "GET", "path": "/api/v1/admin/stats"},
    ]

    # Refusals: unverified target, missing consent, missing 2nd account, identical user_ids, identical tokens, unowned accounts
    refusal_cases = [
        dict(target_verified=False, consent_recorded=True, user_a=acct_a, user_b=acct_b, owned_accounts_verified=True),
        dict(target_verified=True, consent_recorded=False, user_a=acct_a, user_b=acct_b, owned_accounts_verified=True),
        dict(target_verified=True, consent_recorded=True, user_a=acct_a, user_b=None, owned_accounts_verified=True),
        dict(target_verified=True, consent_recorded=True, user_a=acct_a, user_b=acct_a, owned_accounts_verified=True),
        dict(
            target_verified=True,
            consent_recorded=True,
            user_a=acct_a,
            user_b=AuthRoleSession("user_b", "BEARER", "test_token_a_wo08", user_id="user-b"),
            owned_accounts_verified=True,
        ),
        dict(target_verified=True, consent_recorded=True, user_a=acct_a, user_b=acct_b, owned_accounts_verified=False),
    ]
    for kwargs in refusal_cases:
        res = adapter.execute_canonical(
            tmp_path,
            base_url="https://example.com",
            routes=routes,
            registry=reg_e08,
            **_ctx(),
            **kwargs,
        )
        assert res.evidence_state == EvidenceState.NOT_VERIFIED
        assert res.evidence_state != EvidenceState.PASS

    # Run against real fixtures/authz-fixture/insecure_app.py and clean_app.py
    def _load_app(p: Path):
        spec = importlib.util.spec_from_file_location(f"authz_{p.stem}", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.app

    insecure_client = TestClient(_load_app(FIXTURES_DIR / "authz-fixture" / "insecure_app.py"))
    clean_client = TestClient(_load_app(FIXTURES_DIR / "authz-fixture" / "clean_app.py"))

    def make_client_fn(tc: TestClient):
        def _call(session: AuthRoleSession, method: str, url: str):
            path = url.replace("https://securescanbox.xyz", "")
            resp = tc.request(method, path, headers=session.get_headers())
            return resp.status_code, resp.text, dict(resp.headers)

        return _call

    insecure_res = adapter.execute_canonical(
        tmp_path,
        base_url="https://securescanbox.xyz",
        target_verified=True,
        consent_recorded=True,
        user_a=acct_a,
        user_b=acct_b,
        routes=routes,
        client_fn=make_client_fn(insecure_client),
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert insecure_res.evidence_state == EvidenceState.FAIL
    rules = {f.rule_id for f in insecure_res.findings}
    assert "authz-horizontal-privilege-escalation" in rules
    assert "authz-vertical-privilege-escalation" in rules
    assert "authz-protected-route-open-to-anon" in rules
    assert_no_raw_secret(insecure_res.model_dump(), "test_token_a_wo08")
    assert_no_raw_secret(insecure_res.model_dump(), "test_token_b_wo08")

    clean_res = adapter.execute_canonical(
        tmp_path,
        base_url="https://securescanbox.xyz",
        target_verified=True,
        consent_recorded=True,
        user_a=acct_a,
        user_b=acct_b,
        routes=routes,
        client_fn=make_client_fn(clean_client),
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert clean_res.evidence_state == EvidenceState.PASS
    assert clean_res.findings == []
