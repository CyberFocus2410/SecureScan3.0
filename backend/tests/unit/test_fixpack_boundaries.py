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
