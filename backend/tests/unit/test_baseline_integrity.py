"""Regression tests for defensive tool and request integrity boundaries."""
import hashlib
import io
from pathlib import Path
import runpy

import httpx
import pytest

from app.core.errors import SSRFBlockedError
from app.core.safe_fetch import safe_fetch
from app.scanners.iac_config import IacConfigScanner


@pytest.mark.parametrize("digest_kind", ["valid", "corrupt", "missing"])
def test_binary_artifact_sha256_before_publish(tmp_path, monkeypatch, digest_kind):
    import urllib.request

    module = runpy.run_path(str(Path(__file__).parents[2] / "scripts" / "install_tools.py"))
    payload = b"fixture bytes (never executed)"
    digest = hashlib.sha256(payload).hexdigest()
    if digest_kind == "corrupt":
        digest = "0" * 64
    if digest_kind == "missing":
        digest = ""

    class Response(io.BytesIO):
        def geturl(self):
            return "https://github.com/example/release/download/v1/tool"

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda *args, **kwargs: Response(payload))
    spec = {"sha256": digest, "type": "binary", "release_url": "https://github.com/example/tool"}
    dest = tmp_path / "bin"
    if digest_kind == "valid":
        module["install_binary"]("tool", spec, dest)
        assert (dest / "tool").read_bytes() == payload
    else:
        with pytest.raises(ValueError, match="SHA-256"):
            module["install_binary"]("tool", spec, dest)
        assert not (dest / "tool").exists()


@pytest.mark.parametrize("location", [
    "http://github.com/release", "https://127.0.0.1/tool",
    "https://github.com@untrusted.invalid/tool", "https://github.com:8443/tool",
    "https://release-assets.githubusercontent.com.untrusted.invalid/tool",
])
def test_binary_redirect_is_rejected_before_request(location):
    from urllib.request import Request

    module = runpy.run_path(str(Path(__file__).parents[2] / "scripts" / "install_tools.py"))
    handler = module["ReleaseRedirectHandler"]()
    request = Request("https://github.com/example/tool")
    with pytest.raises(ValueError, match="trusted HTTPS"):
        handler.redirect_request(request, None, 302, "Found", {}, location)
    allowed = "https://release-assets.githubusercontent.com/example/tool"
    assert handler.redirect_request(request, None, 302, "Found", {}, allowed).full_url == allowed


def test_outbound_redirect_and_oversized_response_are_rejected(monkeypatch):
    import importlib
    module = importlib.import_module("app.core.safe_fetch")
    original = httpx.Client
    transport = httpx.MockTransport(lambda request: httpx.Response(302, headers={"Location": "/redirect"}))
    def mocked_client(**kwargs):
        assert kwargs["follow_redirects"] is False
        assert kwargs["trust_env"] is False
        return original(transport=transport, **kwargs)
    monkeypatch.setattr(module.socket, "getaddrinfo", lambda *args, **kwargs: [
        (2, 1, 6, "", ("93.184.215.14", 443)),
    ])
    monkeypatch.setattr(module.httpx, "Client", mocked_client)
    with pytest.raises(SSRFBlockedError, match="Redirect"):
        safe_fetch("https://service.example")
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=b"oversized"))
    with pytest.raises(SSRFBlockedError, match="exceeded"):
        safe_fetch("https://service.example", max_response_bytes=3)


def test_iac_findings_retain_internal_tool_identity(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\nUSER root\n", encoding="utf-8")
    result = IacConfigScanner().execute(tmp_path, {})
    assert result.raw_findings
    assert {finding.source_tool for finding in result.raw_findings} == {"builtin_iac_config"}
    assert all(finding.source_version for finding in result.raw_findings)


def test_runtime_rejects_tampered_managed_binary(tmp_path, monkeypatch):
    import json
    from app.core import tools

    digest = hashlib.sha256(b"fixture").hexdigest()
    (tmp_path / "tools.lock").write_text(
        f"tools: {{gitleaks: {{sha256: {digest}}}}}", encoding="utf-8"
    )
    monkeypatch.setattr(tools, "BACKEND_DIR", tmp_path)
    monkeypatch.setattr(tools, "BIN_DIR", tmp_path)
    binary = tmp_path / "gitleaks"
    binary.write_bytes(b"fixture")
    binary.chmod(0o755)
    (tmp_path / ".gitleaks.verified.json").write_text(json.dumps({
        "artifact_sha256": digest, "executable_sha256": digest,
    }), encoding="utf-8")
    assert tools.find_cli_tool("gitleaks") == str(binary)
    binary.write_bytes(b"tampered")
    assert tools.find_cli_tool("gitleaks") is None


def test_outbound_pins_tls_name_and_rejects_unsafe_dns_answers(monkeypatch):
    import importlib
    module = importlib.import_module("app.core.safe_fetch")
    original = httpx.Client
    addresses = ["93.184.215.14"]

    def lookup(host, port, **kwargs):
        assert (host, port) == ("service.example", 443)
        return [(2, 1, 6, "", (address, port)) for address in addresses]

    def on_request(request):
        assert request.url.host == "93.184.215.14"
        assert request.headers["host"] == "service.example"
        assert request.extensions["sni_hostname"] == "service.example"
        return httpx.Response(200, content=b"fixture")

    monkeypatch.setattr(module.socket, "getaddrinfo", lookup)
    monkeypatch.setattr(module.httpx, "Client", lambda **kwargs: original(
        transport=httpx.MockTransport(on_request), **kwargs
    ))
    assert safe_fetch("https://service.example", allowed_hosts=["service.example"])[1] == "fixture"
    addresses.append("127.0.0.1")
    with pytest.raises(SSRFBlockedError, match="non-public"):
        safe_fetch("https://service.example")
    with pytest.raises(SSRFBlockedError, match="allowed list"):
        safe_fetch("https://service.example", allowed_hosts=[])


def test_webhook_without_secret_does_not_send(monkeypatch):
    from app.core.config import settings
    from app.services.webhooks import WebhookService

    monkeypatch.setattr(settings, "WEBHOOK_SECRET", None)
    monkeypatch.setattr(settings, "WEBHOOK_ALLOWED_HOSTS", ["service.example"])

    def unexpected(*args, **kwargs):
        pytest.fail("Unconfigured webhook must not open a connection.")

    monkeypatch.setattr("app.services.webhooks.safe_fetch", unexpected)
    assert not WebhookService.deliver_webhook("https://service.example", "fixture", {})["success"]


def test_unscoped_runtime_modes_are_rejected_before_network(monkeypatch):
    from app.core.errors import DastDisabledError
    from app.dast.pipeline import DastPipeline

    def unexpected(*args, **kwargs):
        pytest.fail("Runtime guard must reject before network validation.")

    monkeypatch.setattr("app.dast.pipeline.assert_safe_target_url", unexpected)
    for mode in ("Passive", "Standard"):
        with pytest.raises(DastDisabledError):
            DastPipeline.run_scan("https://fixture.example.test", intensity=mode)
