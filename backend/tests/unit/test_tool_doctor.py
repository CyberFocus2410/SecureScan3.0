"""Unit tests for tool doctor diagnostic reporting and admin endpoint."""
from fastapi.testclient import TestClient
from app.main import app
from app.services.tool_doctor import run_tool_diagnostics

client = TestClient(app)


def test_run_tool_diagnostics_coverage(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr("app.services.tool_doctor.check_cli_tool", lambda *args: (False, None))
    monkeypatch.setattr("app.services.tool_doctor.get_sandbox_engine", lambda: SimpleNamespace(name="fixture"))

    """Verify tool doctor checks all 10 mandated areas with operational status."""
    report = run_tool_diagnostics()
    assert report["total_areas"] == 10
    assert report["status"] in ("HEALTHY", "DEGRADED")
    assert report["failed_count"] == 0
    assert len(report["tools"]) == 10

    categories = [t["category"] for t in report["tools"]]
    assert "SAST (Multi-language)" in categories
    assert "Deep SAST (Taint)" in categories
    assert "Secrets (Current Files)" in categories
    assert "Secrets (Git History)" in categories
    assert "Dependencies / SCA" in categories
    assert "SBOM Generation" in categories
    assert "Container / Dockerfile" in categories
    assert "Infrastructure as Code (IaC)" in categories
    assert "GitHub Actions" in categories
    assert "Frontend JS Libraries" in categories

    for tool in report["tools"]:
        assert tool["status"] in ("PASS", "FALLBACK_ACTIVE")
        assert tool["active_engine"] is not None


def test_admin_tools_api_endpoint(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "ADMIN_TOOLS_TOKEN", "fixture-operator-token")
    monkeypatch.setattr("app.api.v1.admin.run_tool_diagnostics", lambda: {"status": "DEGRADED"})
    assert client.get("/api/v1/admin/tools").status_code == 403
    assert client.get("/api/v1/admin/tools", headers={"Authorization": "Bearer incorrect"}).status_code == 403
    response = client.get("/api/v1/admin/tools", headers={"Authorization": "Bearer fixture-operator-token"})
    assert response.status_code == 200
    assert response.json()["status"] == "DEGRADED"
