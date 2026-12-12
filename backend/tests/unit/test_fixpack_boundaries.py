"""Regression checks for the list and configuration boundaries in fixpack c9b642e7."""
from pathlib import Path

import pytest

from app.main import app
from app.swarm.contracts import CredentialExposureRecord


def test_credential_record_scrubs_misplaced_values():
    fixture = "ghp_" + "x" * 36
    record = CredentialExposureRecord(file_path=fixture, secret_type=fixture, redacted_preview=fixture)
    assert fixture not in record.model_dump_json()
    assert all("[REDACTED:" in value for value in record.model_dump().values())


@pytest.mark.parametrize("route", [
    "/audits/{audit_id}/compare", "/auth/identities", "/auth/sessions",
    "/organizations", "/organizations/{org_id}/projects",
    "/organizations/{org_id}/projects/{project_id}/members", "/platform/settings",
    "/audits/{audit_id}/security/coverage", "/targets/{target_id}/consent",
])
def test_list_query_limits(route):
    params = app.openapi()["paths"]["/api/v1" + route]["get"]["parameters"]
    schemas = {p["name"]: p["schema"] for p in params}
    assert schemas["limit"]["minimum"] == 1
    assert 1 <= schemas["limit"]["default"] <= schemas["limit"]["maximum"] <= 500
    assert schemas["offset"]["minimum"] == schemas["offset"]["default"] == 0


@pytest.mark.parametrize("filename", ["compose.yaml", "infrastructure/compose.yaml"])
def test_compose_requires_database_password(filename):
    import yaml

    services = yaml.safe_load((Path(__file__).parents[3] / filename).read_text())["services"]
    password = services["postgres"]["environment"]["POSTGRES_PASSWORD"]
    assert password.startswith("${POSTGRES_PASSWORD:?")
    urls = [s["environment"]["DATABASE_URL"] for s in services.values() if "DATABASE_URL" in s.get("environment", {})]
    assert len(urls) == 2
    assert all(password in url for url in urls)


def test_fixpack_skips_rule_matcher_self_mutation_and_uses_file_verifiers():
    from app.services.fix_pack import FixPackGenerator

    matcher_art = FixPackGenerator.generate_finding_fix({
        "id": "f-matcher",
        "rule_id": "sec-sast-insecure-deserialization",
        "title": "Insecure Object Deserialization",
        "file_path": "backend/app/remediation/pipeline.py",
        "start_line": 440,
        "snippet": 'new_text = text.replace("pickle.loads(", "json.loads(")',
    })
    assert matcher_art.patch_kind != "auto_patch"
    assert matcher_art.verification_command == "pytest -k pipeline"

    app_art = FixPackGenerator.generate_finding_fix({
        "id": "f-app",
        "rule_id": "sec-sast-weak-crypto-hash",
        "title": "Weak Hash",
        "file_path": "backend/app/utils/hasher.py",
        "start_line": 5,
        "snippet": "digest = hashlib.md5(data).hexdigest()",
    })
    assert app_art.patch_kind == "auto_patch"
    assert "hashlib.sha256(" in app_art.suggested_diff

    df_art = FixPackGenerator.generate_finding_fix({
        "id": "f-df",
        "rule_id": "cosign-slsa.unpinned-base-image-digest",
        "title": "Unpinned image",
        "file_path": "infrastructure/docker/sidecar-ops.Dockerfile",
        "start_line": 4,
    })
    assert df_art.verification_command == "trivy config infrastructure/docker/sidecar-ops.Dockerfile"

    md_art = FixPackGenerator.generate_finding_fix({
        "id": "f-md",
        "rule_id": "kingfisher.betterleaks.generic-credential-uri",
        "title": "URI",
        "file_path": "docs/notes.md",
        "start_line": 10,
    })
    assert "npm test" not in md_art.verification_command
    assert "gitleaks detect" in md_art.verification_command


def test_iac_config_respects_final_non_root_user_in_dockerfile(tmp_path):
    from app.scanners.iac_config import IacConfigScanner

    df = tmp_path / "hardened.Dockerfile"
    df.write_text("FROM python:3.11.9-slim\nUSER root\nRUN echo ok\nUSER 1000:1000\n", encoding="utf-8")
    res = IacConfigScanner().execute(tmp_path, {})
    assert not any(f.rule_id == "iac-docker-root-user" for f in res.raw_findings)
