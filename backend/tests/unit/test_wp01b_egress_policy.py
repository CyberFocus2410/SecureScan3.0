"""Tracked WP-01B regression tests for strict container egress network isolation (Task 03)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import pytest

from app.core.assessment_execution import execution_capabilities
from app.core.config import Settings, validate_production_settings
from app.execution.context import ExecutionContext, bind_execution_context
from app.sandbox.base import ScannerNetworkPolicyError
from app.sandbox.docker import DockerSandbox
from app.scanners.extended_tools import KatanaCrawlerAdapter
from app.scanners.httpx_probe import HttpxProbeAdapter
from app.scanners.nuclei import NucleiAdapter
from app.scanners.runner import (
    execute_sandboxed_command,
    resolve_scanner_network_policy,
)


def _enable_docker_worker(monkeypatch) -> DockerSandbox:
    sb = DockerSandbox(default_image="securescan-012b-static:local")
    sb._binary = "docker"
    monkeypatch.setattr("app.core.assessment_execution.settings.EXECUTION_ENABLED", True)
    monkeypatch.setattr("app.core.assessment_execution.settings.ENVIRONMENT", "production")
    monkeypatch.setattr("app.core.assessment_execution.settings.SECURESCAN_PROCESS_ROLE", "worker")
    monkeypatch.setattr("app.scanners.runner.settings.ENVIRONMENT", "production")
    monkeypatch.setattr("app.scanners.runner.settings.SECURESCAN_PROCESS_ROLE", "worker")
    monkeypatch.setattr("app.core.assessment_execution.DockerSandbox.is_available", lambda self: True)
    monkeypatch.setattr("app.scanners.runner.get_sandbox_engine", lambda: sb)
    return sb


def test_01_production_rejects_default_bridge_networking(monkeypatch, tmp_path: Path) -> None:
    """1. Production rejects default `bridge` networking across build_container_cmd, runner, and settings."""
    sb = _enable_docker_worker(monkeypatch)
    monkeypatch.setattr("app.core.config.settings.ENVIRONMENT", "production")

    with pytest.raises(ValueError, match="bridge"):
        sb.build_container_cmd(["id"], tmp_path, limits_override={"network": "bridge"})

    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "bridge")

    with pytest.raises(ScannerNetworkPolicyError):
        resolve_scanner_network_policy(True, sandbox=sb)

    bad_cfg = Settings(
        ENVIRONMENT="production",
        DEBUG=False,
        OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=False,
        EXECUTION_ENABLED=True,
        REDIS_URL="redis://:StrongSecret@redis:6379/0",
        SCANNER_NETWORK_POLICY_MODE="egress_proxy",
        SCANNER_EGRESS_PROXY_URL="http://egress-proxy:3128",
        SCANNER_EGRESS_DOCKER_NETWORK="bridge",
    )
    assert any("bridge" in v for v in validate_production_settings(bad_cfg))


def test_02_rejects_nonexistent_docker_networks(monkeypatch, tmp_path: Path) -> None:
    """2. Nonexistent Docker network must fail closed via ScannerNetworkPolicyError and build_container_cmd."""
    sb = _enable_docker_worker(monkeypatch)
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "nonexistent-egress-net")
    monkeypatch.setattr(
        "app.sandbox.docker.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=1, stdout="", stderr="Error: No such network"),
    )

    with pytest.raises(ScannerNetworkPolicyError, match="does not exist"):
        resolve_scanner_network_policy(True, sandbox=sb)

    with pytest.raises(ValueError, match="does not exist"):
        sb.build_container_cmd(["id"], tmp_path, limits_override={"network": "nonexistent-egress-net"})


def test_03_rejects_networks_without_internal_isolation(monkeypatch, tmp_path: Path) -> None:
    """3. Standard non-internal bridge networks (`Internal: false`) must be rejected."""
    sb = _enable_docker_worker(monkeypatch)
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "unisolated-custom-net")
    monkeypatch.setattr(
        "app.sandbox.docker.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps([{"Name": "unisolated-custom-net", "Driver": "bridge", "Internal": False}]),
            stderr="",
        ),
    )

    with pytest.raises(ScannerNetworkPolicyError, match="--internal"):
        resolve_scanner_network_policy(True, sandbox=sb)

    with pytest.raises(ValueError, match="--internal"):
        sb.build_container_cmd(["id"], tmp_path, limits_override={"network": "unisolated-custom-net"})


def test_04_rejects_when_network_inspection_fails(monkeypatch) -> None:
    """4. Failed, malformed, or unavailable Docker network inspection fails closed."""
    sb = _enable_docker_worker(monkeypatch)
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "securescan-egress")

    def boom(*_args, **_kwargs):
        raise OSError("docker daemon unavailable")

    monkeypatch.setattr("app.sandbox.docker.subprocess.run", boom)
    with pytest.raises(ScannerNetworkPolicyError, match="inspection failed"):
        resolve_scanner_network_policy(True, sandbox=sb)

    monkeypatch.setattr(
        "app.sandbox.docker.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="{not-json", stderr=""),
    )
    with pytest.raises(ScannerNetworkPolicyError, match="Malformed"):
        resolve_scanner_network_policy(True, sandbox=sb)


def test_05_rejects_unavailable_or_unverified_proxies(monkeypatch) -> None:
    """5. Configuring a proxy URL alone is rejected if proxy is unreachable, loopback, or carries creds."""
    sb = _enable_docker_worker(monkeypatch)
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "securescan-egress")
    monkeypatch.setattr(
        "app.sandbox.docker.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps([{"Name": "securescan-egress", "Driver": "bridge", "Internal": True}]),
            stderr="",
        ),
    )

    for bad_proxy in (
        "http://127.0.0.1:3128",
        "http://localhost:3128",
        "http://user:pass@egress-proxy:3128",
        "ftp://egress-proxy:3128",
        "",
    ):
        monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", bad_proxy)
        with pytest.raises(ScannerNetworkPolicyError):
            resolve_scanner_network_policy(True, sandbox=sb)

    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
    monkeypatch.setattr(
        "app.scanners.runner.probe_proxy_connectivity",
        lambda *_args, **_kwargs: (False, "Configured egress proxy unreachable"),
    )
    with pytest.raises(ScannerNetworkPolicyError, match="unreachable"):
        resolve_scanner_network_policy(True, sandbox=sb)


def test_06_rejects_unauthorized_additional_network_attachments(monkeypatch, tmp_path: Path) -> None:
    """6. Extra networks, host attachments, multi-network comma strings, and offline escalation are rejected."""
    sb = _enable_docker_worker(monkeypatch)
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "securescan-egress")

    ctx = ExecutionContext(job_id="wp01b-j1", worker_id="w1", lease_id="l1", attempt=1)
    with bind_execution_context(ctx):
        for bad_override in (
            {"extra_networks": ["public-net"]},
            {"networks": ["securescan-egress", "bridge"]},
            {"add_host": ["host.docker.internal:host-gateway"]},
            {"network": "securescan-egress,bridge"},
            {"network": "container:api"},
            {"network": "host"},
        ):
            with pytest.raises((ScannerNetworkPolicyError, ValueError)):
                execute_sandboxed_command(["id"], tmp_path, allow_network=True, limits_override=bad_override)

        with pytest.raises(ScannerNetworkPolicyError, match="offline scan"):
            execute_sandboxed_command(
                ["id"],
                tmp_path,
                allow_network=False,
                limits_override={"network": "securescan-egress"},
            )


def test_07_returns_network_policy_blocked_and_honest_dynamic_capability(monkeypatch, tmp_path: Path) -> None:
    """7. Unavailable egress policy yields NOT_VERIFIED/NETWORK_POLICY_BLOCKED and UNAVAILABLE dynamic capability."""
    _enable_docker_worker(monkeypatch)
    monkeypatch.setattr("app.core.assessment_execution.settings.DAST_ENABLED", True)
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "deny")
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", None)

    caps = execution_capabilities()
    assert caps["static"] == "AVAILABLE"
    assert caps["dynamic"] == "UNAVAILABLE"

    monkeypatch.setattr("app.scanners.nuclei.find_cli_tool", lambda _n: None)
    monkeypatch.setattr("app.scanners.nuclei.sandbox_tool_available", lambda _n: True)
    n_res = NucleiAdapter().execute(tmp_path, {"target_url": "https://example.com"})
    assert n_res.status == "NOT_VERIFIED"
    assert n_res.error_code == "NETWORK_POLICY_BLOCKED"

    monkeypatch.setattr("app.scanners.httpx_probe.find_cli_tool", lambda _n: None)
    monkeypatch.setattr("app.scanners.httpx_probe.is_docker_sandbox_active", lambda: True)
    monkeypatch.setattr("app.scanners.httpx_probe.sandbox_tool_available", lambda _n: True)
    h_res = HttpxProbeAdapter().execute(tmp_path, {"target_url": "https://example.com"})
    assert h_res.status == "NOT_VERIFIED"
    assert h_res.error_code == "NETWORK_POLICY_BLOCKED"

    monkeypatch.setattr("app.scanners.extended_tools.is_docker_sandbox_active", lambda: True)
    monkeypatch.setattr("app.scanners.extended_tools.sandbox_tool_available", lambda *_a, **_kw: True)
    k_res = KatanaCrawlerAdapter().execute(tmp_path, {"target_url": "https://example.com"})
    assert k_res.status == "NOT_VERIFIED"
    assert k_res.error_code == "NETWORK_POLICY_BLOCKED"


def test_08_09_10_offline_execution_ownership_context_and_verified_proxy_connectivity(
    monkeypatch, tmp_path: Path
) -> None:
    """8-10. Offline `--network=none`, ExecutionContext labels, and verified `--internal` proxy execution succeed."""
    sb = _enable_docker_worker(monkeypatch)
    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        if len(cmd) >= 3 and cmd[1:3] == ["network", "inspect"]:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps([{"Name": "securescan-egress", "Driver": "bridge", "Internal": True}]),
                stderr="",
            )
        seen_cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr("app.sandbox.docker.subprocess.run", fake_run)
    monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "deny")

    ctx = ExecutionContext(job_id="wp01b-job", worker_id="wp01b-worker", lease_id="wp01b-lease", attempt=4)
    with bind_execution_context(ctx):
        code_off, _, _, _ = execute_sandboxed_command(["gitleaks", "detect"], tmp_path, allow_network=False)
        assert code_off == 0
        off_str = " ".join(seen_cmds[-1])
        assert "--network=none" in off_str
        assert "--label securescan.job_id=wp01b-job" in off_str
        assert "--label securescan.worker_id=wp01b-worker" in off_str
        assert "--label securescan.lease_id=wp01b-lease" in off_str
        assert "--label securescan.attempt=4" in off_str

        monkeypatch.setattr("app.scanners.runner.settings.SCANNER_NETWORK_POLICY_MODE", "egress_proxy")
        monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_PROXY_URL", "http://egress-proxy:3128")
        monkeypatch.setattr("app.scanners.runner.settings.SCANNER_EGRESS_DOCKER_NETWORK", "securescan-egress")
        monkeypatch.setattr("app.scanners.runner.probe_proxy_connectivity", lambda *_a, **_kw: (True, "ok"))
        monkeypatch.setattr("app.core.assessment_execution.settings.DAST_ENABLED", True)
        assert execution_capabilities()["dynamic"] == "AVAILABLE"

        code_on, _, _, _ = execute_sandboxed_command(["nuclei", "-u", "https://example.com"], tmp_path, allow_network=True)
        assert code_on == 0
        on_str = " ".join(seen_cmds[-1])
        assert "--network=securescan-egress" in on_str
        assert "-e HTTP_PROXY" in on_str and "-e HTTPS_PROXY" in on_str and "-e NO_PROXY" in on_str
        assert "--label securescan.job_id=wp01b-job" in on_str
        assert "--label securescan.attempt=4" in on_str
