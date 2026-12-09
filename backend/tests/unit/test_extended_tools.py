"""Unit tests for extended real CLI security adapters."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from app.core.errors import SSRFBlockedError
from app.scanners.extended_tools import (
    ActionlintAdapter,
    CheckovAdapter,
    GosecAdapter,
    GrypeAdapter,
    HadolintAdapter,
    KatanaCrawlerAdapter,
    KubeLinterAdapter,
    KubescapeAdapter,
    PipAuditAdapter,
    SqlfluffAdapter,
    SyftSbomAdapter,
    TestsslAdapter,
    TrivyAdapter,
    ZizmorAdapter,
    get_extended_dast_adapters,
    get_extended_static_adapters,
)


def test_extended_adapter_registries_and_applicability(tmp_path: Path) -> None:
    static_adapters = get_extended_static_adapters()
    dast_adapters = get_extended_dast_adapters()
    assert len(static_adapters) == 12
    assert len(dast_adapters) == 2

    # Empty repo marks file-specific scanners NOT_APPLICABLE instead of failing
    for cls in (HadolintAdapter, ZizmorAdapter, ActionlintAdapter, CheckovAdapter, KubescapeAdapter, KubeLinterAdapter, GosecAdapter, PipAuditAdapter, SqlfluffAdapter):
        res = cls().execute(tmp_path, {})
        assert res.status == "NOT_APPLICABLE"


def test_trivy_grype_hadolint_zizmor_parsers(tmp_path: Path) -> None:
    trivy_json = json.dumps({
        "Results": [{
            "Target": "/repo/requirements.txt",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-9999",
                "PkgName": "requests",
                "InstalledVersion": "2.25.0",
                "FixedVersion": "2.32.3",
                "Severity": "HIGH",
                "Title": "SSRF in requests",
                "CweIDs": ["CWE-918"],
            }],
        }]
    })
    tf = TrivyAdapter().parse_output(trivy_json, "", tmp_path, {})
    assert len(tf) == 1
    assert tf[0].rule_id == "trivy.CVE-2024-9999"
    assert tf[0].file_path == "requirements.txt"

    grype_json = json.dumps({
        "matches": [{
            "vulnerability": {"id": "GHSA-abc", "severity": "Critical", "fix": {"versions": ["1.2.3"]}},
            "artifact": {"name": "urllib3", "version": "1.26.0", "locations": [{"path": "/repo/poetry.lock"}]},
        }]
    })
    gf = GrypeAdapter().parse_output(grype_json, "", tmp_path, {})
    assert len(gf) == 1
    assert gf[0].file_path == "poetry.lock"

    hl_json = json.dumps([{"code": "DL3008", "level": "warning", "file": "/repo/Dockerfile", "line": 4, "message": "Pin versions"}])
    hf = HadolintAdapter().parse_output(hl_json, "", tmp_path, {})
    assert len(hf) == 1
    assert hf[0].rule_id == "hadolint.DL3008"
    assert hf[0].file_path == "Dockerfile"

    sarif_json = json.dumps({
        "runs": [{
            "results": [{
                "ruleId": "unpinned-uses",
                "level": "warning",
                "message": {"text": "Action is not pinned to a full SHA"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/repo/.github/workflows/ci.yml"}, "region": {"startLine": 12}}}],
            }]
        }]
    })
    zf = ZizmorAdapter().parse_output(sarif_json, "", tmp_path, {})
    assert len(zf) == 1
    assert zf[0].rule_id == "zizmor.unpinned-uses"
    assert zf[0].file_path == ".github/workflows/ci.yml"


def test_syft_and_dast_ssrf_and_katana_parser(tmp_path: Path) -> None:
    cdx = json.dumps({"components": [{"name": "unpinned-pkg", "version": "latest"}, {"name": "pinned", "version": "1.0.0"}]})
    sf = SyftSbomAdapter().parse_output(cdx, "", tmp_path, {})
    assert len(sf) == 1
    assert sf[0].rule_id == "syft.unpinned-component"

    with pytest.raises(SSRFBlockedError):
        KatanaCrawlerAdapter().execute(tmp_path, {"target_url": "http://127.0.0.1:8080"})
    with pytest.raises(SSRFBlockedError):
        TestsslAdapter().execute(tmp_path, {"target_url": "http://169.254.169.254/latest"})

    k_out = json.dumps({"request": {"endpoint": "https://example.com/.env"}}) + "\n"
    kf = KatanaCrawlerAdapter().parse_output(k_out, "", tmp_path, {"target_url": "https://example.com"})
    assert len(kf) == 1
    assert kf[0].rule_id == "katana.exposed-env"

    with patch("app.scanners.extended_tools.find_cli_tool", return_value=None), patch(
        "app.scanners.extended_tools.is_docker_sandbox_active", return_value=False
    ):
        miss = TrivyAdapter().execute(tmp_path, {})
        assert miss.status == "NOT_VERIFIED"
        assert miss.error_code == "MISSING_CLI"
