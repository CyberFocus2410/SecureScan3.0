"""Tracked WP-01A security remediation unit tests (Tasks 01-04 & 07)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextvars
import json
from pathlib import Path
from types import SimpleNamespace
import httpx
import pytest
import yaml

from app.core.assessment_execution import active_isolation_backend, execution_capabilities
from app.core.config import Settings, validate_production_settings
from app.core.errors import SSRFBlockedError
from app.core.safe_fetch import safe_fetch_response
from app.dast.crawler import ScopedCrawler
from app.dpdp.live_site_audit import LiveSiteDpdpAuditor
from app.evidence.schemas import EvidenceState
from app.execution.context import ExecutionContext, bind_execution_context
from app.sandbox.base import ExecutionOwnershipError, ScannerNetworkPolicyError
from app.sandbox.bubblewrap import BubblewrapSandbox
from app.sandbox.docker import DockerSandbox
from app.scanners.extended_tools import (
    GrypeAdapter,
    PipAuditAdapter,
    TrivyAdapter,
)
from app.scanners.httpx_probe import HttpxProbeAdapter
from app.scanners.nuclei import NucleiAdapter
from app.scanners.perf_resilience.e18_lighthouse import LighthouseAdapter
from app.scanners.perf_resilience.e19_axe_core import AxeCoreAdapter
from app.scanners.runner import execute_sandboxed_command, resolve_scanner_network_policy
from app.scanners.trufflehog import TruffleHogAdapter
from app.scanners.wave1_tools import (
    CargoAuditAdapter,
    GovulncheckAdapter,
    GuardDogAdapter,
    NpmAuditAdapter,
    PinactAdapter,
    YarnAuditAdapter,
)
from app.scanners.wave2_tools import _safe_http_probe
from app.scanners.wave3_sidecars import BundlerAuditAdapter
from app.scanners.wave4_integrations import EpssKevAttackEnricher

ROOT = Path(__file__).resolve().parents[3]


def test_bubblewrap_version_only_insufficient_when_functional_probe_fails(monkeypatch) -> None:
    """Blocked WP-01R #1: `bwrap --version` succeeding cannot make unprivileged Bubblewrap 'AVAILABLE'."""
    sb = BubblewrapSandbox()
    monkeypatch.setattr("app.sandbox.bubblewrap.shutil.which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)

    def fake_run(cmd, **_kwargs):
        if "--version" in cmd:
            return SimpleNamespace(returncode=0, stdout="bubblewrap 0.9.0", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="bwrap: setting up uid map: Permission denied")

    monkeypatch.setattr("app.sandbox.bubblewrap.subprocess.run", fake_run)
    assert sb.is_available() is False


def test_production_api_refuses_ready_without_verified_worker_heartbeat(monkeypatch) -> None:
    """WP-01R debt #1: Production API never claims isolation ready from local Docker alone."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setattr("app.core.assessment_execution.settings.ENVIRONMENT", "production")
    monkeypatch.setattr("app.core.assessment_execution.settings.SECURESCAN_PROCESS_ROLE", "api")
    monkeypatch.setattr("app.core.assessment_execution.settings.EXECUTION_ENABLED", True)
    monkeypatch.setattr("app.core.assessment_execution.settings.SANDBOX_BACKEND", "docker")
    monkeypatch.setattr("app.core.assessment_execution.DockerSandbox.is_available", lambda self: True)
    monkeypatch.setattr(
        "app.workers.worker_beacon.has_verified_isolated_worker",
        lambda **_kwargs: (False, "Worker heartbeat missing or expired"),
    )

    assert active_isolation_backend() is None
    caps = execution_capabilities()
    assert caps["static"] == "UNAVAILABLE"


def test_compose_and_dockerfiles_enforce_no_sys_admin_no_api_socket_and_redis_auth() -> None:
    """Deployment configs must keep CAP_SYS_ADMIN disabled, API socket-free, and Redis password-protected."""
    for compose_rel in ("compose.yaml", "infrastructure/compose.yaml"):
        data = yaml.safe_load((ROOT / compose_rel).read_text(encoding="utf-8"))
        services = data.get("services") or {}
        api_vols = " ".join(str(v) for v in (services.get("api", {}).get("volumes") or []))
        assert "docker.sock" not in api_vols, f"{compose_rel} must not mount docker.sock on api"
        redis_cmd = " ".join(str(x) for x in (services.get("redis", {}).get("command") or []))
        assert "--requirepass" in redis_cmd and "REDIS_PASSWORD" in redis_cmd
        for svc_name, svc_cfg in services.items():
            caps = [str(c).upper() for c in (svc_cfg.get("cap_add") or [])]
            assert "SYS_ADMIN" not in caps, f"{compose_rel}:{svc_name} must not grant CAP_SYS_ADMIN"
            assert not svc_cfg.get("privileged", False), f"{compose_rel}:{svc_name} must not run privileged"


def test_safe_fetch_blocks_redirects_to_loopback_private_link_local_and_metadata(monkeypatch) -> None:
    """Blocked WP-01R #2: Every redirect hop must pass DNS pinning and SSRF validation."""
    monkeypatch.setattr(
        "app.core.safe_fetch.socket.getaddrinfo",
        lambda host, *_args, **_kwargs: [(2, 1, 6, "", ("93.184.216.34", 443))]
        if host == "app.example.com"
        else [(2, 1, 6, "", ("127.0.0.1", 80))],
    )

    for bad_location in (
        "http://127.0.0.1:8080/internal",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://10.0.0.5:8080/admin",
        "http://172.16.0.9/secret",
        "http://192.168.1.2/router",
    ):
        calls: list[str] = []

        def handler(request: httpx.Request, loc: str = bad_location) -> httpx.Response:
            calls.append(request.headers.get("Host", ""))
            return httpx.Response(302, headers={"Location": loc})

        transport = httpx.MockTransport(handler)
        with pytest.raises(SSRFBlockedError):
            safe_fetch_response(
                "https://app.example.com/start",
                max_redirects=3,
                transport=transport,
                reject_compressed=False,
            )
        assert len(calls) == 1, f"Redirect to {bad_location} must fail before second request"


def test_safe_fetch_allows_validated_same_host_redirect_and_ignores_env_proxy(monkeypatch) -> None:
    """Validated same-origin redirects succeed while ignoring HTTP_PROXY/HTTPS_PROXY environment variables."""
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setattr(
        "app.core.safe_fetch.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )

    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if request.url.path == "/v1":
            return httpx.Response(302, headers={"Location": "https://app.example.com/v2"})
        return httpx.Response(200, content=b"verified-ok", headers={"Content-Type": "text/plain"})

    code, body, _, final_url = safe_fetch_response(
        "https://app.example.com/v1",
        max_redirects=3,
        allowed_hosts=("app.example.com",),
        transport=httpx.MockTransport(handler),
        reject_compressed=False,
    )
    assert code == 200
    assert body == b"verified-ok"
    assert final_url == "https://app.example.com/v2"
    assert seen_paths == ["/v1", "/v2"]


def test_scoped_crawler_rejects_redirect_to_internal_metadata_host(monkeypatch) -> None:
    """ScopedCrawler must reject a 302 from verified host into cloud metadata or foreign hosts."""
    monkeypatch.setattr(
        "app.core.safe_fetch.socket.getaddrinfo",
        lambda host, *_args, **_kwargs: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    crawler = ScopedCrawler("https://app.example.com", max_requests=5)

    def fake_safe_fetch_response(url: str, **kwargs):
        hop_validator = kwargs.get("hop_validator")
        for candidate in (url, "http://169.254.169.254/latest/meta-data/"):
            ok, reason = hop_validator(candidate)
            if not ok:
                raise SSRFBlockedError(reason)
        return 200, b"", {}, url

    monkeypatch.setattr("app.dast.crawler.safe_fetch_response", fake_safe_fetch_response)
    pages = crawler.crawl()
    assert pages == []


def test_outbound_scanners_use_ssrf_controls_and_gate_threat_intel(monkeypatch) -> None:
    """HTTPX probe, wave2 probe, live DPDP auditor, and EPSS/KEV enforce SSRF & egress flags."""
    with pytest.raises(SSRFBlockedError):
        _safe_http_probe("http://169.254.169.254/latest/meta-data/")

    with pytest.raises(SSRFBlockedError):
        HttpxProbeAdapter().execute(Path("."), {"target_url": "http://127.0.0.1:8080"})

    with pytest.raises(SSRFBlockedError):
        LiveSiteDpdpAuditor.audit("http://10.0.0.1/")

    monkeypatch.setattr("app.scanners.wave4_integrations.settings.THREAT_INTEL_EGRESS_ENABLED", False)
    assert EpssKevAttackEnricher._fetch_epss(["CVE-2024-0001"]) == {}


def test_static_sca_adapters_remain_network_denied_by_default() -> None:
    """Static dependency/SCA adapters must declare `allow_network = False` so containers keep `--network=none`."""
    for cls in (
        TrivyAdapter,
        GrypeAdapter,
        PipAuditAdapter,
        NpmAuditAdapter,
        YarnAuditAdapter,
        CargoAuditAdapter,
        GovulncheckAdapter,
        GuardDogAdapter,
        PinactAdapter,
        BundlerAuditAdapter,
    ):
        assert cls.allow_network is False, f"{cls.__name__} must keep allow_network = False"
    osv_src = (ROOT / "backend/app/scanners/osv.py").read_text(encoding="utf-8")
    assert "allow_network=False" in osv_src and "allow_network=True" not in osv_src


def test_network_enabled_container_fails_closed_without_egress_proxy(monkeypatch, tmp_path: Path) -> None:
    """Scanner `allow_network=True` must raise ScannerNetworkPolicyError -> NOT_VERIFIED, never unrestricted bridge."""
    monkeypatch.setattr("app.core.assessment_execution.settings.EXECUTION_ENABLED", True)
    monkeypatch.setattr("app.core.assessment_execution.settings.ENVIRONMENT", "development")
    monkeypatch.setattr("app.core.assessment_execution.active_isolation_backend", lambda: "docker")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "deny")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", None)

    fake_sb = DockerSandbox(default_image="securescan-012b-static:local")
    monkeypatch.setattr("app.scanners.runner.get_sandbox_engine", lambda: fake_sb)

    with pytest.raises(ScannerNetworkPolicyError):
        execute_sandboxed_command(["nuclei"], tmp_path, allow_network=True)

    monkeypatch.setattr("app.scanners.nuclei.find_cli_tool", lambda _n: None)
    monkeypatch.setattr("app.scanners.nuclei.sandbox_tool_available", lambda _n: True)
    res = NucleiAdapter().execute(tmp_path, {"target_url": "https://example.com"})
    assert res.status == "NOT_VERIFIED"
    assert res.error_code == "NETWORK_POLICY_BLOCKED"


def test_egress_proxy_policy_configures_isolated_network_and_proxy_env(monkeypatch, tmp_path: Path) -> None:
    """When verified internal network + egress_proxy policy are present, containers attach strictly to internal net with proxy env."""
    monkeypatch.setattr("app.core.assessment_execution.settings.EXECUTION_ENABLED", True)
    monkeypatch.setattr("app.core.assessment_execution.settings.ENVIRONMENT", "production")
    monkeypatch.setattr("app.scanners.runner.settings.ENVIRONMENT", "production")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "securescan-egress")
    monkeypatch.setattr("app.scanners.runner.assert_safe_target_url", lambda u: u)
    monkeypatch.setattr(
        "app.sandbox.docker.DockerSandbox.inspect_network_internal",
        lambda self, net: (net == "securescan-egress", "verified internal"),
    )
    monkeypatch.setattr(
        "app.scanners.runner.probe_proxy_connectivity",
        lambda *_args, **_kwargs: (True, "verified reachable"),
    )

    net_mode, env_map = resolve_scanner_network_policy(True, target_url="https://example.com")
    assert net_mode == "securescan-egress"
    assert env_map["HTTPS_PROXY"] == "http://egress-proxy:3128"
    assert env_map["NO_PROXY"] == ""

    captured: dict = {}

    class StubDocker(DockerSandbox):
        def execute(self, cmd, worktree_dir, timeout_seconds=None, limits_override=None, image=None, container_name=None):
            captured["limits"] = limits_override
            return 0, "", "", 1

    monkeypatch.setattr("app.scanners.runner.get_sandbox_engine", lambda: StubDocker())
    ctx = ExecutionContext(job_id="audit-77", worker_id="worker-9", lease_id="lease-77", attempt=1)
    with bind_execution_context(ctx):
        with pytest.raises(ScannerNetworkPolicyError):
            execute_sandboxed_command(
                ["nuclei"],
                tmp_path,
                allow_network=True,
                limits_override={"network": "host"},
            )
        execute_sandboxed_command(
            ["nuclei"],
            tmp_path,
            allow_network=True,
            limits_override={"job_id": "forged-job"},
        )
    assert captured["limits"]["network"] == "securescan-egress"
    assert captured["limits"]["job_id"] == "audit-77"


def test_execution_context_propagates_across_threadpool_to_docker_labels(monkeypatch, tmp_path: Path) -> None:
    """ExecutionContext must propagate via ContextVar into worker ThreadPoolExecutor and Docker `--label` flags."""
    sb = DockerSandbox(default_image="securescan-012b-static:local")
    sb._binary = "docker"
    cmds: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr("app.sandbox.docker.subprocess.run", fake_run)
    monkeypatch.setattr("app.core.assessment_execution.settings.EXECUTION_ENABLED", True)
    monkeypatch.setattr("app.scanners.runner.get_sandbox_engine", lambda: sb)

    ctx = ExecutionContext(job_id="audit-99", worker_id="worker-alpha", lease_id="lease-xyz", attempt=3)
    with bind_execution_context(ctx):
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut = pool.submit(
                contextvars.copy_context().run,
                execute_sandboxed_command,
                ["gitleaks"],
                tmp_path,
                allow_network=False,
            )
            code, _, _, _ = fut.result()
    assert code == 0
    run_cmd = next(c for c in cmds if len(c) > 1 and c[1] == "run")
    cmd_str = " ".join(run_cmd)
    assert "--network=none" in cmd_str
    assert "--label securescan.managed=true" in cmd_str
    assert "--label securescan.job_id=audit-99" in cmd_str
    assert "--label securescan.worker_id=worker-alpha" in cmd_str
    assert "--label securescan.lease_id=lease-xyz" in cmd_str
    assert "--label securescan.attempt=3" in cmd_str

    with pytest.raises(ExecutionOwnershipError):
        bad_ctx = ExecutionContext(job_id="bad id with space", worker_id="w1", lease_id="l1", attempt=1)
        execute_sandboxed_command(["id"], tmp_path, execution_context=bad_ctx)


def test_production_blocks_direct_host_cli_fallbacks(monkeypatch, tmp_path: Path) -> None:
    """Production must refuse unisolated Lighthouse, axe-core, and host TruffleHog git-log fallbacks."""
    monkeypatch.setattr("app.core.config.settings.ENVIRONMENT", "production")
    monkeypatch.setattr("app.scanners.perf_resilience.e18_lighthouse.find_cli_tool", lambda _n: "/usr/bin/lighthouse")
    monkeypatch.setattr("app.scanners.perf_resilience.e19_axe_core.find_cli_tool", lambda _n: "/usr/bin/axe")

    lh = LighthouseAdapter().execute_canonical(
        target_url="https://example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        organization_id="o1",
        project_id="p1",
        scan_id="s1",
        asset_id="a1",
    )
    assert lh.evidence_state == EvidenceState.NOT_VERIFIED
    assert "production" in " ".join(lh.errors).lower()

    ax = AxeCoreAdapter().execute_canonical(
        target_url="https://example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        organization_id="o1",
        project_id="p1",
        scan_id="s1",
        asset_id="a1",
    )
    assert ax.evidence_state == EvidenceState.NOT_VERIFIED
    assert "production" in " ".join(ax.errors).lower()

    (tmp_path / ".git").mkdir()
    monkeypatch.setattr("app.scanners.trufflehog.is_docker_sandbox_active", lambda: False)
    assert TruffleHogAdapter()._scan_git_history(tmp_path) == []


def test_validate_production_settings_enforces_redis_auth_and_network_mode() -> None:
    """Production validator rejects unauthenticated Redis URLs and invalid network policy modes."""
    bad = Settings(
        ENVIRONMENT="production",
        DEBUG=False,
        OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=False,
        EXECUTION_ENABLED=True,
        REDIS_URL="redis://redis:6379/0",
        REDIS_PASSWORD=None,
        SCANNER_NETWORK_POLICY_MODE="deny",
    )
    violations = validate_production_settings(bad)
    assert any("authentication credentials" in v for v in violations)

    bad_net = Settings(
        ENVIRONMENT="production",
        DEBUG=False,
        OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=False,
        EXECUTION_ENABLED=True,
        REDIS_URL="redis://:StrongSecret@redis:6379/0",
        SCANNER_NETWORK_POLICY_MODE="egress_proxy",
        SCANNER_EGRESS_PROXY_URL=None,
    )
    violations_net = validate_production_settings(bad_net)
    assert any("SCANNER_EGRESS_PROXY_URL" in v for v in violations_net)

    good = Settings(
        ENVIRONMENT="production",
        DEBUG=False,
        OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=False,
        EXECUTION_ENABLED=True,
        REDIS_URL="redis://:StrongSecret@redis:6379/0",
        SCANNER_NETWORK_POLICY_MODE="egress_proxy",
        SCANNER_EGRESS_PROXY_URL="http://egress-proxy:3128",
    )
    assert validate_production_settings(good) == []
