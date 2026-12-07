"""Integration benchmark suite for WO-08 Cybersecurity Engines (E06-E08, E10-E12, E14, E15).

Evaluates precision and recall against a defined vulnerable + clean negative-control corpus
(OWASP / Juice-Shop / crAPI / IaC / AI / AuthZ fixtures) using real local engines
(Bandit 1.8.0, Checkov 3.2.355, Custom AST, IacConfigScanner, AiSecurityScanner,
AuthzBolaAdapter, OsvScannerAdapter, Gitleaks/TruffleHog).
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pytest
from starlette.testclient import TestClient

from app.authz.auth_session import AuthRoleSession
from app.core.security import assert_no_raw_secret
from app.evidence.correlator import check_provenance_coverage, correlate_findings
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import CanonicalFinding, EvidenceState
from app.execution.engine_registry import EngineRegistry, EngineState
from app.scanners import (
    AiSecurityScanner,
    AuthzBolaAdapter,
    BanditAdapter,
    CheckovAdapter,
    CustomRulesScanner,
    GitleaksAdapter,
    IacConfigScanner,
    OsvScannerAdapter,
    TruffleHogAdapter,
)

pytestmark = pytest.mark.security_engines

ROOT_DIR = Path(__file__).resolve().parents[3]
FIXTURES_DIR = ROOT_DIR / "fixtures"


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    expected_rules: frozenset[str]
    runner: Callable[[Path], NormalizedAdapterResult]
    is_negative_control: bool = False


def _ctx(case_id: str) -> dict[str, str]:
    return {
        "organization_id": "org-bench",
        "project_id": "proj-bench",
        "scan_id": f"scan-{case_id}",
        "asset_id": f"asset-{case_id}",
        "repo_revision": "1ed2101",
    }


def _active_reg(tmp_path: Path, engine_id: str) -> EngineRegistry:
    reg_path = tmp_path / f"reg_{engine_id}.json"
    shutil.copyfile(EngineRegistry().path, reg_path)
    reg = EngineRegistry(reg_path)
    reg.set_state(engine_id, EngineState.ACTIVE)
    return reg


def test_security_engine_benchmark_precision_and_recall(tmp_path: Path, capsys) -> None:
    """Measure true precision >= 0.95 and recall >= 0.90 across the defined supported benchmark subset."""
    reg_e06 = _active_reg(tmp_path, "E06")
    reg_e12 = _active_reg(tmp_path, "E12")

    # Prepare synthetic OWASP / Juice-Shop / crAPI-style isolated fixture directories
    # 1. Vulnerable Python OWASP suite (SQLi, Cmd Injection, Pickle Deser, Weak MD5)
    py_vuln_dir = tmp_path / "owasp_py_vuln"
    py_vuln_dir.mkdir()
    (py_vuln_dir / "routes.py").write_text(
        "\n".join(
            [
                "import hashlib, os, pickle, subprocess",
                "from flask import request",
                "",
                "def search(email: str):",
                "    q = f\"SELECT * FROM users WHERE email = '{email}'\"",
                "    return q",
                "",
                "def ping():",
                "    host = request.args.get('host', 'localhost')",
                "    return subprocess.run('ping -c 1 ' + host, shell=True)",
                "",
                "def load_blob(raw: bytes):",
                "    return pickle.loads(raw)",
                "",
                "def hash_pw(pw: str):",
                "    return hashlib.md5(pw.encode()).hexdigest()",
            ]
        ),
        encoding="utf-8",
    )

    # 2. Clean Python OWASP negative control
    py_clean_dir = tmp_path / "owasp_py_clean"
    py_clean_dir.mkdir()
    (py_clean_dir / "routes.py").write_text(
        "\n".join(
            [
                "import hashlib, json, shlex",
                "from sqlalchemy import text",
                "",
                "def search(email: str):",
                "    return text('SELECT * FROM users WHERE email = :email')",
                "",
                "def safe_arg(host: str):",
                "    return shlex.quote(host)",
                "",
                "def load_blob(raw: str):",
                "    return json.loads(raw)",
                "",
                "def hash_pw(pw: str):",
                "    return hashlib.sha256(pw.encode()).hexdigest()",
            ]
        ),
        encoding="utf-8",
    )

    # 3. Vulnerable FastAPI / crAPI-style path traversal, JWT, DTO exposure
    fastapi_vuln_dir = tmp_path / "fastapi_vuln"
    fastapi_vuln_dir.mkdir()
    (fastapi_vuln_dir / "app.py").write_text(
        "\n".join(
            [
                "import jwt",
                "from fastapi import FastAPI",
                "from pydantic import BaseModel",
                "",
                "app = FastAPI()",
                "",
                "class UserResponse(BaseModel):",
                "    id: int",
                "    password_hash: str",
                "",
                "def read_upload(name: str):",
                "    with open('/srv/uploads/' + name) as fh:",
                "        return fh.read()",
                "",
                "def parse_tok(tok: str):",
                "    return jwt.decode(tok, verify=False)",
            ]
        ),
        encoding="utf-8",
    )

    # 4. Secrets positive + negative control
    secrets_vuln_dir = tmp_path / "secrets_vuln"
    secrets_vuln_dir.mkdir()
    aws_secret = "AKIAIOSFODNN7EXAMPLE8888"
    gh_secret = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    (secrets_vuln_dir / "config.py").write_text(
        f"AWS_ACCESS_KEY_ID = '{aws_secret}'\nGITHUB_TOKEN = '{gh_secret}'\n",
        encoding="utf-8",
    )
    secrets_clean_dir = tmp_path / "secrets_clean"
    secrets_clean_dir.mkdir()
    (secrets_clean_dir / "config.py").write_text(
        "import os\nAWS_ACCESS_KEY_ID = os.environ['AWS_ACCESS_KEY_ID']\n",
        encoding="utf-8",
    )

    # 5. SCA positive + negative control
    sca_vuln_dir = tmp_path / "sca_vuln"
    sca_vuln_dir.mkdir()
    (sca_vuln_dir / "requirements.txt").write_text("urllib3==1.26.4\njinja2==2.11.2\n", encoding="utf-8")
    (sca_vuln_dir / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "vuln-app", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.15"},
                },
            }
        ),
        encoding="utf-8",
    )
    sca_clean_dir = tmp_path / "sca_clean"
    sca_clean_dir.mkdir()
    (sca_clean_dir / "requirements.txt").write_text("fastapi==0.111.0\npydantic==2.7.4\n", encoding="utf-8")

    # 6. AuthZ/BOLA fixture apps
    def _load_app(path: Path):
        spec = importlib.util.spec_from_file_location(f"bench_authz_{path.stem}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.app

    insecure_tc = TestClient(_load_app(FIXTURES_DIR / "authz-fixture" / "insecure_app.py"))
    clean_tc = TestClient(_load_app(FIXTURES_DIR / "authz-fixture" / "clean_app.py"))
    acct_a = AuthRoleSession("user_a", "BEARER", "test_token_a_bench", user_id="bench-a")
    acct_b = AuthRoleSession("user_b", "BEARER", "test_token_b_bench", user_id="bench-b")
    authz_routes = [
        {"method": "GET", "path": "/api/v1/profile"},
        {"method": "GET", "path": "/api/v1/documents/{id}", "user_b_object_id": "doc-user-b-1"},
        {"method": "GET", "path": "/api/v1/admin/stats"},
    ]

    def _make_authz_client(tc: TestClient):
        def _call(session: AuthRoleSession, method: str, url: str):
            path = url.replace("https://securescanbox.xyz", "")
            resp = tc.request(method, path, headers=session.get_headers())
            return resp.status_code, resp.text, dict(resp.headers)

        return _call

    cases: list[BenchmarkCase] = [
        BenchmarkCase(
            case_id="bandit_owasp_py_vuln",
            expected_rules=frozenset({"CWE-89", "CWE-78", "CWE-94", "CWE-327"}),
            runner=lambda _: BanditAdapter().execute_canonical(
                py_vuln_dir, registry=reg_e06, **_ctx("bandit_owasp_py_vuln")
            ),
        ),
        BenchmarkCase(
            case_id="bandit_owasp_py_clean",
            expected_rules=frozenset(),
            is_negative_control=True,
            runner=lambda _: BanditAdapter().execute_canonical(
                py_clean_dir, registry=reg_e06, **_ctx("bandit_owasp_py_clean")
            ),
        ),
        BenchmarkCase(
            case_id="custom_ast_node_cmdi",
            expected_rules=frozenset({"CWE-78"}),
            runner=lambda _: CustomRulesScanner().execute_canonical(
                FIXTURES_DIR / "vulnerable-node-api",
                {"detected_languages": ["JavaScript"], "detected_frameworks": ["Express"]},
                **_ctx("custom_ast_node_cmdi"),
            ),
        ),
        BenchmarkCase(
            case_id="custom_ast_fastapi_vuln",
            expected_rules=frozenset({"CWE-200", "CWE-22", "CWE-347"}),
            runner=lambda _: CustomRulesScanner().execute_canonical(
                fastapi_vuln_dir,
                {"detected_languages": ["Python"], "detected_frameworks": ["FastAPI"]},
                **_ctx("custom_ast_fastapi_vuln"),
            ),
        ),
        BenchmarkCase(
            case_id="custom_ast_clean_api",
            expected_rules=frozenset(),
            is_negative_control=True,
            runner=lambda _: CustomRulesScanner().execute_canonical(
                FIXTURES_DIR / "clean-api",
                {"detected_languages": ["Python"], "detected_frameworks": ["FastAPI"]},
                **_ctx("custom_ast_clean_api"),
            ),
        ),
        BenchmarkCase(
            case_id="secrets_gitleaks_fixture",
            expected_rules=frozenset({"SECRET-AWS-ACCESS-KEY", "SECRET-GITHUB-TOKEN"}),
            runner=lambda _: GitleaksAdapter().execute_canonical(
                secrets_vuln_dir, allow_fixture_fallback=True, **_ctx("secrets_gitleaks_fixture")
            ),
        ),
        BenchmarkCase(
            case_id="secrets_clean_control",
            expected_rules=frozenset(),
            is_negative_control=True,
            runner=lambda _: GitleaksAdapter().execute_canonical(
                secrets_clean_dir, allow_fixture_fallback=True, **_ctx("secrets_clean_control")
            ),
        ),
        BenchmarkCase(
            case_id="sca_osv_vuln",
            expected_rules=frozenset({"GHSA-Q2Q7-5PP4-W6PG", "GHSA-H5C8-RQWP-CP95", "GHSA-P6MC-M468-83GW"}),
            runner=lambda _: OsvScannerAdapter().execute_canonical(
                sca_vuln_dir, allow_fixture_fallback=True, **_ctx("sca_osv_vuln")
            ),
        ),
        BenchmarkCase(
            case_id="sca_osv_clean",
            expected_rules=frozenset(),
            is_negative_control=True,
            runner=lambda _: OsvScannerAdapter().execute_canonical(
                sca_clean_dir, allow_fixture_fallback=True, **_ctx("sca_osv_clean")
            ),
        ),
        BenchmarkCase(
            case_id="iac_config_vuln",
            expected_rules=frozenset({"IAC-CONTAINER-ROOT-USER", "IAC-PUBLIC-STORAGE", "IAC-OPEN-INGRESS"}),
            runner=lambda _: IacConfigScanner().execute_canonical(
                FIXTURES_DIR / "insecure-iac", **_ctx("iac_config_vuln")
            ),
        ),
        BenchmarkCase(
            case_id="iac_checkov_real_vuln",
            expected_rules=frozenset({"IAC-PUBLIC-STORAGE", "IAC-OPEN-INGRESS"}),
            runner=lambda _: CheckovAdapter().execute_canonical(
                FIXTURES_DIR / "insecure-iac", registry=reg_e12, **_ctx("iac_checkov_real_vuln")
            ),
        ),
        BenchmarkCase(
            case_id="iac_config_clean",
            expected_rules=frozenset(),
            is_negative_control=True,
            runner=lambda _: IacConfigScanner().execute_canonical(
                FIXTURES_DIR / "clean-iac", **_ctx("iac_config_clean")
            ),
        ),
        BenchmarkCase(
            case_id="authz_bola_insecure",
            expected_rules=frozenset({"CWE-639", "CWE-285", "CWE-306"}),
            runner=lambda _: AuthzBolaAdapter().execute_canonical(
                tmp_path,
                base_url="https://securescanbox.xyz",
                target_verified=True,
                consent_recorded=True,
                user_a=acct_a,
                user_b=acct_b,
                routes=authz_routes,
                client_fn=_make_authz_client(insecure_tc),
                allow_fixture_mode=True,
                **_ctx("authz_bola_insecure"),
            ),
        ),
        BenchmarkCase(
            case_id="authz_bola_clean",
            expected_rules=frozenset(),
            is_negative_control=True,
            runner=lambda _: AuthzBolaAdapter().execute_canonical(
                tmp_path,
                base_url="https://securescanbox.xyz",
                target_verified=True,
                consent_recorded=True,
                user_a=acct_a,
                user_b=acct_b,
                routes=authz_routes,
                client_fn=_make_authz_client(clean_tc),
                allow_fixture_mode=True,
                **_ctx("authz_bola_clean"),
            ),
        ),
        BenchmarkCase(
            case_id="ai_security_insecure",
            expected_rules=frozenset({"OWASP-LLM01", "CWE-798", "CWE-94", "CWE-285", "CWE-639", "CWE-400"}),
            runner=lambda _: AiSecurityScanner().execute_canonical(
                FIXTURES_DIR / "ai-fixtures", **_ctx("ai_security_insecure")
            ),
        ),
    ]

    # Run clean AI fixture separately in its own folder so insecure_ai_app.py isn't co-located
    ai_clean_dir = tmp_path / "ai_clean"
    ai_clean_dir.mkdir()
    shutil.copyfile(FIXTURES_DIR / "ai-fixtures" / "clean_ai_app.py", ai_clean_dir / "clean_ai_app.py")
    cases.append(
        BenchmarkCase(
            case_id="ai_security_clean",
            expected_rules=frozenset(),
            is_negative_control=True,
            runner=lambda _: AiSecurityScanner().execute_canonical(
                ai_clean_dir, **_ctx("ai_security_clean")
            ),
        )
    )

    tp = 0
    fp = 0
    fn = 0
    all_findings: list[CanonicalFinding] = []

    for case in cases:
        res = case.runner(tmp_path)
        assert res.evidence_state != EvidenceState.ERROR, f"{case.case_id} errored: {res.errors}"
        all_findings.extend(res.findings)

        # For AI insecure fixture, only evaluate findings on insecure_ai_app.py (exclude clean_ai_app.py)
        case_findings = res.findings
        if case.case_id == "ai_security_insecure":
            case_findings = [f for f in res.findings if "insecure_ai_app.py" in (f.location.file_path or "")]

        detected_rules = {f.canonical_rule_id.upper() for f in case_findings} | {
            f.rule_id.upper() for f in case_findings
        }
        expected_upper = {r.upper() for r in case.expected_rules}
        if case.is_negative_control:
            # Exclude low/informational POTENTIAL_GAP on clean_api if any non-vuln heuristic triggered;
            # on clean controls we expect zero FAIL findings.
            fail_findings = [f for f in case_findings if f.evidence_state == EvidenceState.FAIL]
            fp += len(fail_findings)
        else:
            matched = expected_upper & detected_rules
            missed = expected_upper - detected_rules
            tp += len(matched)
            fn += len(missed)

    # Assert zero raw secrets leaked in any finding
    for secret_val in (aws_secret, gh_secret, "test_token_a_bench", "test_token_b_bench"):
        for f in all_findings:
            assert_no_raw_secret(f.model_dump(), secret_val)

    # Assert 100% provenance coverage on all findings from versioned engines (check_provenance_coverage)
    versioned_findings = [
        f for f in all_findings if f.provenance.tool_version not in {"unknown", "unversioned"}
    ]
    cov = check_provenance_coverage(versioned_findings)
    assert cov.coverage_ratio == 1.0, f"Incomplete provenance: {cov.missing_by_finding}"

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    print(
        f"WO-08 BENCHMARK: TP={tp} FP={fp} FN={fn} "
        f"PRECISION={precision:.4f} RECALL={recall:.4f} CASES={len(cases)}"
    )
    assert precision >= 0.95, f"Benchmark precision {precision:.4f} < 0.95 (TP={tp}, FP={fp})"
    assert recall >= 0.90, f"Benchmark recall {recall:.4f} < 0.90 (TP={tp}, FN={fn})"
