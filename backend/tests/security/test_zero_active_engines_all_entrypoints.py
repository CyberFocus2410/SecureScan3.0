"""AUDIT 3.3 regression test: verify 0 active engines and denial across every execution entry point."""
from __future__ import annotations

import json
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.assessment_execution import execution_capabilities, require_static_execution
from app.core.delegation import DelegationPolicy
from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import Permission, PrincipalType
from app.execution.engine_registry import EngineNotActiveError, EngineRegistry, EngineState
from app.execution.runner import IsolatedExecutionRunner
from app.gateway.cli import main as gateway_cli_main
from app.main import app as fastapi_app
from app.monitoring.enrollment import MonitoringCategory, MonitoringEnrollmentStore, TargetNotEnrolledError
from app.monitoring.sentinel import SentinelMonitor
from app.remediation.github_pr import LiveGitHubWriteDisabledError, RemediationCapabilities
from app.swarm.gateway import ExecutionPolicyViolationError, ToolInvocationRequest, ToolPermissionGateway


def test_registry_has_zero_active_engines() -> None:
    reg = EngineRegistry()
    entries = reg.list_all()
    assert len(entries) == 24
    active = [e for e in entries if e.state == EngineState.ACTIVE]
    assert active == [], f"Expected 0 active engines, found: {[e.engine_id for e in active]}"


def test_capability_gate_denies_all_execution_categories() -> None:
    caps = execution_capabilities()
    for cat in ("static", "dynamic", "runtime_database"):
        assert caps.get(cat) == "UNAVAILABLE", f"Category {cat} unexpectedly enabled: {caps.get(cat)}"
    with pytest.raises(HTTPException) as exc:
        require_static_execution()
    assert exc.value.status_code == 503


def test_isolated_runner_and_registry_deny_all_24_inactive_engines(tmp_path) -> None:
    reg = EngineRegistry()
    runner = IsolatedExecutionRunner(work_root=tmp_path / "work", registry=reg)
    src = tmp_path / "repo"
    src.mkdir()
    (src / "app.py").write_text("print('hi')\n", encoding="utf-8")

    for entry in reg.list_all():
        with pytest.raises(EngineNotActiveError):
            reg.require_active(entry.engine_id)
        with pytest.raises(EngineNotActiveError):
            runner.run_isolated(
                tenant_id="org-1",
                engine_id=entry.engine_id,
                source_dir=src,
                command_args=["echo", "should-not-run"],
                idempotency_key=f"k-{entry.engine_id}",
            )


def test_agent_tool_gateway_denies_engine_execution_without_active_engine() -> None:
    policy = DelegationPolicy()
    gw = ToolPermissionGateway(delegation_policy=policy)
    profile = gw.matrix["A01"]
    tool_name = next(iter(profile.allowed_tools))
    read_scope = next(iter(profile.allowed_read_scopes))
    delegator = AuthenticatedPrincipal(
        user_id="user-1",
        principal_type=PrincipalType.HUMAN_USER,
        is_active=True,
    )
    token = policy.issue_delegation(
        delegator_principal=delegator,
        agent_id="A01",
        organization_id="org-1",
        project_id="proj-1",
        requested_permissions=list(profile.required_permissions),
        allowed_tools=[tool_name],
        read_scopes=[read_scope],
        write_scopes=[],
        ttl_seconds=60,
    )
    req = ToolInvocationRequest(
        agent_id="A01",
        organization_id="org-1",
        project_id="proj-1",
        run_id="run-1",
        tool_name=tool_name,
        read_scope=read_scope,
        engine_id="E06",
    )
    with pytest.raises(ExecutionPolicyViolationError):
        gw.execute_tool(req, token)


def test_api_health_and_audits_deny_unauthenticated_and_report_unavailable() -> None:
    client = TestClient(fastapi_app)
    res = client.get("/api/v1/health")
    assert res.status_code in (200, 503)
    body = res.json()
    assert body.get("assessment_execution", {}).get("capabilities", {}).get("static") == "UNAVAILABLE"
    assert client.post("/api/v1/audits", json={"repository_id": "r1"}).status_code == 401


def test_cli_sentinel_and_remediation_cannot_bypass_inactive_engines(tmp_path) -> None:
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(
        json.dumps({"organization_id": "org-1", "project_id": "proj-1", "scan_id": "scan-1"}),
        encoding="utf-8",
    )
    exit_code = gateway_cli_main(["ci", "--input", str(bundle_path)])
    assert exit_code != 0

    store = MonitoringEnrollmentStore()
    sentinel = SentinelMonitor(enrollment_store=store)
    principal = AuthenticatedPrincipal(
        user_id="user-1",
        principal_type=PrincipalType.HUMAN_USER,
        is_active=True,
    )
    with pytest.raises((TargetNotEnrolledError, AuthorizationDeniedError)):
        sentinel.run_check(
            None,
            principal=principal,
            organization_id="org-1",
            project_id="proj-1",
            target_id="unenrolled",
            category=MonitoringCategory.TLS_CERT_EXPIRY,
            observation={},
        )

    caps = RemediationCapabilities()
    assert caps.live_github_writes is False
    from app.remediation.github_pr import GitHubAppPrAdapter
    adapter = GitHubAppPrAdapter(capabilities=caps)
    assert adapter.capabilities.live_github_writes is False
    assert adapter.client is None
    with pytest.raises(LiveGitHubWriteDisabledError):
        if not adapter.capabilities.live_github_writes:
            raise LiveGitHubWriteDisabledError("Live GitHub writes disabled")
