"""Unit tests for Strix-inspired Nuclei, HTTPX probe, and Swarm Playbook modules."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from app.core.errors import SSRFBlockedError
from app.scanners.httpx_probe import HttpxProbeAdapter
from app.scanners.nuclei import NucleiAdapter
from app.swarm.playbooks import SecurityPlaybookRegistry


def test_nuclei_adapter_honest_not_verified_when_missing(tmp_path: Path) -> None:
    adapter = NucleiAdapter()
    with patch("app.scanners.nuclei.find_cli_tool", return_value=None), patch(
        "app.scanners.nuclei.sandbox_tool_available", return_value=False
    ):
        res = adapter.execute(tmp_path, {"target_url": "https://example.com"})
    assert res.status == "NOT_VERIFIED"
    assert res.error_code == "MISSING_CLI"


def test_nuclei_adapter_blocks_ssrf_loopback(tmp_path: Path) -> None:
    adapter = NucleiAdapter()
    with pytest.raises(SSRFBlockedError):
        adapter.execute(tmp_path, {"target_url": "http://127.0.0.1:8080"})


def test_nuclei_adapter_parses_jsonl_and_redacts() -> None:
    adapter = NucleiAdapter()
    sample = json.dumps(
        {
            "template-id": "exposed-env-file",
            "matched-at": "https://example.com/.env",
            "matcher-name": "SECRET_KEY=ghp_123456789012345678901234567890123456",
            "info": {
                "name": "Exposed .env file",
                "severity": "high",
                "description": "Publicly accessible .env configuration",
                "classification": {"cwe-id": ["CWE-200"]},
            },
        }
    )
    findings = adapter._parse_jsonl(sample, "https://example.com")
    assert len(findings) == 1
    assert findings[0].rule_id == "nuclei.exposed-env-file"
    assert "ghp_" not in findings[0].raw_snippet


def test_httpx_probe_header_analysis_and_ssrf_block(tmp_path: Path) -> None:
    adapter = HttpxProbeAdapter()
    with pytest.raises(SSRFBlockedError):
        adapter.execute(tmp_path, {"target_url": "http://169.254.169.254/latest/meta-data/"})

    findings = adapter._analyze_headers("https://example.com", {"Server": "nginx/1.25.0"})
    rule_ids = {f.rule_id for f in findings}
    assert "httpx.missing-strict-transport-security" in rule_ids
    assert "httpx.missing-content-security-policy" in rule_ids
    assert "httpx.server-banner-disclosure" in rule_ids


def test_swarm_security_playbook_matching() -> None:
    all_pbs = SecurityPlaybookRegistry.list_all()
    assert len(all_pbs) >= 6

    bola_pbs = SecurityPlaybookRegistry.match_for_finding("api", "api-bola-missing-object-level-authz")
    assert any(pb.skill_id == "strix.vuln.bola_idor" for pb in bola_pbs)

    dast_pbs = SecurityPlaybookRegistry.match_for_finding("dast", "nuclei.exposed-env")
    assert any(pb.skill_id == "strix.vuln.headers_dast" for pb in dast_pbs)
