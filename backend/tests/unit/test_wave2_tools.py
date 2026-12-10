"""Unit, SSRF-block, target-ownership, and live-sandbox tests for Wave 2 DAST/TLS/DNS adapters."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.scanners.wave2_tools import (
    ArjunAdapter,
    CheckDmarcAdapter,
    CorsyOriginProbeAdapter,
    CrtShWatcherAdapter,
    CryptolyzerAdapter,
    CspEvaluatorAdapter,
    GraphqlCopAdapter,
    SchemathesisAdapter,
    SslyzeAdapter,
    SubdomainTakeoverAdapter,
    WebanalyzeAdapter,
)


def test_wave2_ssrf_and_verified_target_gates(tmp_path):
    # Verified-target tools refuse unverified targets BEFORE touching network
    for cls in (SchemathesisAdapter, ArjunAdapter, SubdomainTakeoverAdapter):
        res = cls().execute(tmp_path, {"target_url": "https://example.com", "target_verified": False})
        assert res.status == "NOT_APPLICABLE"
        assert res.error_code == "TARGET_NOT_VERIFIED"

    # Loopback / metadata SSRF URLs must be blocked across live adapters
    for cls in (CspEvaluatorAdapter, CorsyOriginProbeAdapter, CrtShWatcherAdapter):
        with pytest.raises(Exception):
            cls().execute(tmp_path, {"target_url": "http://169.254.169.254/latest/meta-data/", "target_verified": True})


def test_wave2_csp_and_cors_evaluators():
    missing = CspEvaluatorAdapter.evaluate_csp_header(None, "https://example.com")
    assert any("missing-csp" in f.rule_id for f in missing)

    weak = CspEvaluatorAdapter.evaluate_csp_header(
        "default-src * 'unsafe-inline' 'unsafe-eval'",
        "https://example.com",
    )
    rule_ids = {f.rule_id for f in weak}
    assert "csp-evaluator.script-unsafe-inline" in rule_ids
    assert "csp-evaluator.script-unsafe-eval" in rule_ids
    assert "csp-evaluator.wildcard-script-src" in rule_ids
    assert "csp-evaluator.missing-object-src" in rule_ids

    cors_crit = CorsyOriginProbeAdapter.evaluate_cors_response(
        "https://securescan-cors-check.invalid",
        "https://securescan-cors-check.invalid",
        "true",
        "https://example.com/api",
    )
    assert len(cors_crit) == 1
    assert cors_crit[0].severity.value == "CRITICAL"

    cors_null = CorsyOriginProbeAdapter.evaluate_cors_response(
        "null", "null", "true", "https://example.com/api"
    )
    assert len(cors_null) == 1
    assert "null-origin" in cors_null[0].rule_id


def test_wave2_cli_parsers(tmp_path):
    assert len(SchemathesisAdapter().parse_output(
        "GET /api/items -> [500] 500 Internal Server Error", "", tmp_path, {"openapi_url": "https://example.com/openapi.json"}
    )) == 1

    assert len(GraphqlCopAdapter().parse_output(
        json.dumps([{"title": "Introspection Query Enabled", "result": True, "severity": "HIGH", "description": "Schema exposed"}]),
        "", tmp_path, {"graphql_url": "https://example.com/graphql"}
    )) == 1

    assert len(ArjunAdapter().parse_output(
        json.dumps({"https://example.com/search": {"params": ["debug", "admin"]}}),
        "", tmp_path, {}
    )) == 1

    assert len(WebanalyzeAdapter().parse_output(
        json.dumps({"hostname": "https://example.com", "matches": [{"app_name": "jQuery", "version": "1.12.4"}]}) + "\n",
        "", tmp_path, {"target_url": "https://example.com"}
    )) == 1

    assert len(SslyzeAdapter().parse_output(
        json.dumps({"server_scan_results": [{"scan_result": {
            "tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [{"cipher_suite": {"name": "TLS_RSA_WITH_AES_128_CBC_SHA"}}]}},
            "certificate_info": {"result": {"certificate_deployments": [{"verified_certificate_chain": None}]}},
        }}]}),
        "", tmp_path, {"target_url": "https://example.com", "tls_host_port": "example.com:443"}
    )) == 2

    assert len(CheckDmarcAdapter().parse_output(
        json.dumps({"spf": {"valid": False, "error": "No SPF record"}, "dmarc": {"valid": True, "tags": {"p": {"value": "none"}}}, "dnssec": False}),
        "", tmp_path, {"dmarc_domain": "example.com"}
    )) == 3

    assert len(CryptolyzerAdapter().parse_output(
        '{"versions": ["tls1_0", "tls1_2"]}', "", tmp_path, {"target_url": "https://example.com", "crypto_target": "example.com:443"}
    )) == 1


def test_wave2_live_sandbox_dast_on_public_targets(tmp_path):
    from app.scanners.runner import _TOOL_IMAGE_CACHE, is_docker_sandbox_active, sandbox_tool_available
    from app.scanners.tool_catalog import get_dast_adapters

    assert len(get_dast_adapters("DEEP")) >= 13
    _TOOL_IMAGE_CACHE.clear()
    if not (is_docker_sandbox_active() and sandbox_tool_available("webanalyze")):
        return

    # Live passive verification against our own public frontend deployment
    target = "https://securescan3.vercel.app"
    for adapter in (
        CspEvaluatorAdapter(),
        CorsyOriginProbeAdapter(),
        WebanalyzeAdapter(),
        CheckDmarcAdapter(),
        SslyzeAdapter(),
    ):
        res = adapter.execute(tmp_path, {"target_url": target, "target_verified": False})
        assert res.status == "COMPLETED", f"{adapter.tool_name} returned {res.status} ({res.error_message})"

