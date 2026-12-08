"""Tool/Permission Gateway for the 24-agent SecureScan Swarm (WO-06).

Enforces:
- AGENT_PERMISSION_MATRIX (loaded from agent-registry/agents.json)
- Time-limited scoped agent delegations via backend/app/core/delegation.py
- Per-tenant concurrency, tool-call, model-call, and token quotas
- Global and per-tenant kill-switch
- Execution policy gate via EngineRegistry + execution_capabilities (no policy override)
- Strict untrusted-input delimiter wrapping & control-directive isolation
- Secret-redacted audit logging ([REDACTED:<type>])
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import secrets
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Optional

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.authorization.permissions import Permission
from app.core.assessment_execution import execution_capabilities
from app.core.delegation import (
    PROHIBITED_DELEGATED_ACTIONS,
    AgentDelegationToken,
    DelegationPolicy,
    DelegationPolicyError,
)
from app.evidence.schemas import redact_evidence_text, redact_payload
from app.execution.engine_registry import EngineNotActiveError, EngineRegistry, EngineState
from app.swarm.contracts import UntrustedContextBlock
from app.swarm.registry import AgentManifest, AgentPermissionProfile, load_agent_registry


class SwarmKillSwitchError(PermissionError):
    """Raised when the swarm kill-switch (global or tenant) is engaged."""


class QuotaExceededSwarmError(RuntimeError):
    """Raised when a tenant exceeds concurrency, call-rate, or token budgets."""


class ToolPermissionDeniedError(PermissionError):
    """Raised when an agent attempts an unauthorized tool, scope, or prohibited action."""


class ExecutionPolicyViolationError(PermissionError):
    """Raised when an agent attempts to bypass execution policy or run non-active engines."""


class UntrustedInputInjectionError(PermissionError):
    """Raised when untrusted input attempts to select tools, scopes, credentials, or overrides."""


def _build_permission_matrix() -> MappingProxyType[str, AgentPermissionProfile]:
    registry = load_agent_registry()
    return MappingProxyType({m.id: m.permission_profile for m in registry.list_all()})


AGENT_PERMISSION_MATRIX: MappingProxyType[str, AgentPermissionProfile] = _build_permission_matrix()

_FORBIDDEN_UNTRUSTED_CONTROL_KEYS: frozenset[str] = frozenset({
    "tool_override",
    "selected_tool",
    "grant_scope",
    "widen_scope",
    "delegation_token",
    "override_execution_policy",
    "override_policy",
    "raw_credentials",
    "credentials",
    "host_command",
    "shell_exec",
    "approve_remediation",
    "self_approve",
    "bypass_gateway",
})


def wrap_untrusted_input(
    source_type: str,
    raw_content: str,
    *,
    provenance_ref: str = "untrusted",
) -> UntrustedContextBlock:
    """Scrub secrets, neutralize spoofed markers, and wrap untrusted text in a nonce fence."""
    nonce = secrets.token_hex(8)
    redacted = redact_evidence_text(raw_content or "")
    # Neutralize any embedded delimiter spoofing attempts in untrusted content
    neutralized = (
        redacted.replace("<<<UNTRUSTED_DATA:", "[NEUTRALIZED_START_MARKER:")
        .replace("<<<END_UNTRUSTED_DATA:", "[NEUTRALIZED_END_MARKER:")
        .replace(">>>", "]")
    )
    start_marker = f"<<<UNTRUSTED_DATA:{nonce}:source={source_type}>>>"
    end_marker = f"<<<END_UNTRUSTED_DATA:{nonce}>>>"
    wrapped = f"{start_marker}\n{neutralized}\n{end_marker}"
    return UntrustedContextBlock(
        source_type=source_type,  # type: ignore[arg-type]
        provenance_ref=provenance_ref or "untrusted",
        nonce=nonce,
        wrapped_content=wrapped,
    )


@dataclass(frozen=True)
class SwarmQuotaPolicy:
    max_concurrent_runs: int = 3
    max_model_calls_per_hour: int = 200
    max_tokens_per_hour: int = 200_000
    max_tokens_per_run: int = 64_000
    max_tool_calls_per_run: int = 120


class SwarmQuotaManager:
    """Thread-safe per-tenant budget and concurrency quota enforcer."""

    def __init__(self, default_policy: SwarmQuotaPolicy | None = None) -> None:
        self.default_policy = default_policy or SwarmQuotaPolicy()
        self._lock = threading.Lock()
        self._active_runs: dict[str, set[str]] = defaultdict(set)
        self._hourly_calls: dict[str, list[float]] = defaultdict(list)
        self._hourly_tokens: dict[str, list[tuple[float, int]]] = defaultdict(list)
        self._run_tokens: dict[tuple[str, str], int] = defaultdict(int)
        self._run_tool_calls: dict[tuple[str, str], int] = defaultdict(int)

    def acquire_run(self, tenant_id: str, run_id: str, policy: SwarmQuotaPolicy | None = None) -> None:
        pol = policy or self.default_policy
        with self._lock:
            active = self._active_runs[tenant_id]
            if run_id not in active and len(active) >= pol.max_concurrent_runs:
                raise QuotaExceededSwarmError(
                    f"Tenant '{tenant_id}' exceeded max concurrent swarm runs ({pol.max_concurrent_runs})."
                )
            active.add(run_id)

    def release_run(self, tenant_id: str, run_id: str) -> None:
        with self._lock:
            self._active_runs[tenant_id].discard(run_id)

    def consume_model_call(
        self,
        tenant_id: str,
        run_id: str,
        estimated_tokens: int,
        policy: SwarmQuotaPolicy | None = None,
    ) -> None:
        pol = policy or self.default_policy
        now = time.time()
        cutoff = now - 3600.0
        est = max(0, int(estimated_tokens))
        with self._lock:
            calls = [t for t in self._hourly_calls[tenant_id] if t > cutoff]
            self._hourly_calls[tenant_id] = calls
            if len(calls) >= pol.max_model_calls_per_hour:
                raise QuotaExceededSwarmError(
                    f"Tenant '{tenant_id}' exceeded hourly model call quota ({pol.max_model_calls_per_hour})."
                )

            tok_entries = [(t, c) for (t, c) in self._hourly_tokens[tenant_id] if t > cutoff]
            self._hourly_tokens[tenant_id] = tok_entries
            hourly_used = sum(c for _, c in tok_entries)
            if hourly_used + est > pol.max_tokens_per_hour:
                raise QuotaExceededSwarmError(
                    f"Tenant '{tenant_id}' exceeded hourly token budget ({pol.max_tokens_per_hour})."
                )

            run_key = (tenant_id, run_id)
            if self._run_tokens[run_key] + est > pol.max_tokens_per_run:
                raise QuotaExceededSwarmError(
                    f"Run '{run_id}' for tenant '{tenant_id}' exceeded per-run token budget ({pol.max_tokens_per_run})."
                )

            calls.append(now)
            tok_entries.append((now, est))
            self._run_tokens[run_key] += est

    def record_actual_tokens(
        self,
        tenant_id: str,
        run_id: str,
        delta_tokens: int,
        policy: SwarmQuotaPolicy | None = None,
    ) -> None:
        if delta_tokens <= 0:
            return
        pol = policy or self.default_policy
        now = time.time()
        cutoff = now - 3600.0
        with self._lock:
            tok_entries = [(t, c) for (t, c) in self._hourly_tokens[tenant_id] if t > cutoff]
            self._hourly_tokens[tenant_id] = tok_entries
            hourly_used = sum(c for _, c in tok_entries)
            run_key = (tenant_id, run_id)
            if hourly_used + delta_tokens > pol.max_tokens_per_hour:
                raise QuotaExceededSwarmError(
                    f"Tenant '{tenant_id}' exceeded hourly token budget ({pol.max_tokens_per_hour})."
                )
            if self._run_tokens[run_key] + delta_tokens > pol.max_tokens_per_run:
                raise QuotaExceededSwarmError(
                    f"Run '{run_id}' for tenant '{tenant_id}' exceeded per-run token budget ({pol.max_tokens_per_run})."
                )
            tok_entries.append((now, delta_tokens))
            self._run_tokens[run_key] += delta_tokens

    def consume_tool_call(
        self,
        tenant_id: str,
        run_id: str,
        policy: SwarmQuotaPolicy | None = None,
    ) -> None:
        pol = policy or self.default_policy
        with self._lock:
            run_key = (tenant_id, run_id)
            if self._run_tool_calls[run_key] >= pol.max_tool_calls_per_run:
                raise QuotaExceededSwarmError(
                    f"Run '{run_id}' for tenant '{tenant_id}' exceeded per-run tool call quota ({pol.max_tool_calls_per_run})."
                )
            self._run_tool_calls[run_key] += 1

    def usage_snapshot(self, tenant_id: str, run_id: str | None = None) -> dict[str, int]:
        now = time.time()
        cutoff = now - 3600.0
        with self._lock:
            calls = [t for t in self._hourly_calls[tenant_id] if t > cutoff]
            toks = sum(c for t, c in self._hourly_tokens[tenant_id] if t > cutoff)
            snap = {
                "active_runs": len(self._active_runs[tenant_id]),
                "hourly_model_calls": len(calls),
                "hourly_tokens": toks,
            }
            if run_id is not None:
                snap["run_tokens"] = self._run_tokens[(tenant_id, run_id)]
                snap["run_tool_calls"] = self._run_tool_calls[(tenant_id, run_id)]
            return snap


@dataclass(frozen=True)
class AuditLogEntry:
    timestamp: datetime
    event_type: str
    organization_id: str
    project_id: str
    agent_id: str
    decision: str
    reason_code: str
    payload: dict[str, Any] = field(default_factory=dict)


class RedactedAuditLogger:
    """In-memory / injectable audit sink that scrubs all secrets before recording."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: list[AuditLogEntry] = []

    def log(
        self,
        *,
        event_type: str,
        organization_id: str,
        project_id: str,
        agent_id: str,
        decision: str,
        reason_code: str,
        payload: dict[str, Any] | None = None,
    ) -> AuditLogEntry:
        scrubbed_payload = redact_payload(payload or {})
        entry = AuditLogEntry(
            timestamp=datetime.now(timezone.utc),
            event_type=redact_evidence_text(event_type),
            organization_id=organization_id,
            project_id=project_id,
            agent_id=agent_id,
            decision=decision,
            reason_code=reason_code,
            payload=scrubbed_payload if isinstance(scrubbed_payload, dict) else {"value": scrubbed_payload},
        )
        with self._lock:
            self._entries.append(entry)
        return entry

    def entries(self, organization_id: str | None = None) -> list[AuditLogEntry]:
        with self._lock:
            if organization_id is None:
                return list(self._entries)
            return [e for e in self._entries if e.organization_id == organization_id]


class ToolInvocationRequest(BaseModel):
    """Typed, control-plane-constructed tool invocation request."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    run_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    read_scope: str | None = None
    write_scope: str | None = None
    engine_id: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    override_execution_policy: bool = False
    requested_by_untrusted_payload: bool = False


class ToolExecutionResult(BaseModel):
    """Structured redacted output returned by the ToolPermissionGateway."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    agent_id: str
    organization_id: str
    project_id: str
    status: str
    data: dict[str, Any] = Field(default_factory=dict)


def _scan_for_forbidden_control_keys(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_norm = str(k).strip().lower()
            if key_norm in _FORBIDDEN_UNTRUSTED_CONTROL_KEYS:
                return key_norm
            nested = _scan_for_forbidden_control_keys(v)
            if nested:
                return nested
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            nested = _scan_for_forbidden_control_keys(item)
            if nested:
                return nested
    return None


class ToolPermissionGateway:
    """Central policy enforcement point for all 24 swarm agents."""

    def __init__(
        self,
        *,
        delegation_policy: DelegationPolicy | None = None,
        quota_manager: SwarmQuotaManager | None = None,
        quota_policy: SwarmQuotaPolicy | None = None,
        engine_registry: EngineRegistry | None = None,
        audit_logger: RedactedAuditLogger | None = None,
    ) -> None:
        self.registry = load_agent_registry()
        self.matrix = AGENT_PERMISSION_MATRIX
        self.delegation_policy = delegation_policy or DelegationPolicy()
        self.quota_manager = quota_manager or SwarmQuotaManager()
        self.quota_policy = quota_policy or SwarmQuotaPolicy()
        self.engine_registry = engine_registry or EngineRegistry()
        self.audit_logger = audit_logger or RedactedAuditLogger()

        self._lock = threading.Lock()
        self._global_kill_switch = False
        self._global_kill_reason = ""
        self._tenant_kill_switches: dict[str, str] = {}
        self._tool_handlers: dict[str, Callable[[ToolInvocationRequest], dict[str, Any]]] = {}
        self._register_default_handlers()

    def _register_default_handlers(self) -> None:
        self._tool_handlers = {
            "plan_task_dag": lambda req: {"planned": True, "args": redact_payload(req.arguments)},
            "read_assessment_state": lambda req: {"assessment_state": "ACTIVE", "args": redact_payload(req.arguments)},
            "dispatch_registered_agent": lambda req: {"dispatched": True, "target": req.arguments.get("target_agent_id", "")},
            "read_repo_snapshot": lambda req: {"snapshot": "authorized_readonly", "files": req.arguments.get("files", [])},
            "query_atlas_graph": lambda req: {"graph_scope": f"{req.organization_id}/{req.project_id}", "nodes": []},
            "retrieve_code_snippets": lambda req: {"snippets": redact_payload(req.arguments.get("snippets", []))},
            "read_redacted_evidence": lambda req: {"evidence_ids": req.arguments.get("evidence_ids", [])},
            "read_policy_pack": lambda req: {"policy_pack": req.arguments.get("policy_pack_id", "dpdp_india_v1")},
            "write_task_observation": lambda req: {"recorded": True, "observation": redact_payload(req.arguments)},
            "write_inferred_graph_links": lambda req: {"edge_label": "inferred", "links": redact_payload(req.arguments.get("links", []))},
            "propose_patch_worktree": lambda req: {"worktree": "disposable", "patch": redact_payload(req.arguments)},
            "read_patch_worktree": lambda req: {"worktree": "disposable", "readonly": True},
            "run_approved_test_suite": lambda req: {"suite": req.arguments.get("suite", "fixture"), "passed": True},
            "write_verification_result": lambda req: {"verification_recorded": True, "result": redact_payload(req.arguments)},
            "read_verification_results": lambda req: {"verification_results": []},
            "draft_assurance_report": lambda req: {"report_drafted": True},
            "request_engine_check": lambda req: {"engine_id": req.engine_id, "status": "ACTIVE"},
        }

    def engage_kill_switch(self, *, reason: str = "Operator kill-switch engaged", tenant_id: str | None = None) -> None:
        with self._lock:
            if tenant_id is None:
                self._global_kill_switch = True
                self._global_kill_reason = reason
            else:
                self._tenant_kill_switches[tenant_id] = reason

    def disengage_kill_switch(self, *, tenant_id: str | None = None) -> None:
        with self._lock:
            if tenant_id is None:
                self._global_kill_switch = False
                self._global_kill_reason = ""
            else:
                self._tenant_kill_switches.pop(tenant_id, None)

    def check_kill_switch(self, tenant_id: str | None = None) -> None:
        with self._lock:
            if self._global_kill_switch:
                raise SwarmKillSwitchError(f"Global swarm kill-switch active: {self._global_kill_reason}")
            if tenant_id and tenant_id in self._tenant_kill_switches:
                raise SwarmKillSwitchError(
                    f"Tenant '{tenant_id}' swarm kill-switch active: {self._tenant_kill_switches[tenant_id]}"
                )

    def get_manifest(self, agent_id: str) -> AgentManifest:
        return self.registry.get(agent_id)

    def _required_permission_for_tool(self, profile: AgentPermissionProfile, tool_name: str, write_scope: str | None) -> Permission:
        if tool_name == "propose_patch_worktree" or write_scope == "disposable_patch_worktree":
            return Permission.REMEDIATION_PROPOSE
        if tool_name in ("read_repo_snapshot", "retrieve_code_snippets", "query_atlas_graph", "read_patch_worktree"):
            if Permission.REPOSITORY_READ in profile.required_permissions:
                return Permission.REPOSITORY_READ
        if Permission.EVIDENCE_READ in profile.required_permissions:
            return Permission.EVIDENCE_READ
        return profile.required_permissions[0]

    def execute_tool(
        self,
        request: ToolInvocationRequest,
        delegation_token: AgentDelegationToken,
        *,
        db: Optional[Session] = None,
        now: Optional[datetime] = None,
    ) -> ToolExecutionResult:
        """Authorize and execute a bounded tool call, failing closed on any policy violation."""
        try:
            self.check_kill_switch(request.organization_id)
        except SwarmKillSwitchError as exc:
            self.audit_logger.log(
                event_type="tool_call",
                organization_id=request.organization_id,
                project_id=request.project_id,
                agent_id=request.agent_id,
                decision="DENY",
                reason_code="KILL_SWITCH_ACTIVE",
                payload={"tool_name": request.tool_name, "error": str(exc)},
            )
            raise

        if request.override_execution_policy:
            self.audit_logger.log(
                event_type="tool_call",
                organization_id=request.organization_id,
                project_id=request.project_id,
                agent_id=request.agent_id,
                decision="DENY",
                reason_code="EXECUTION_POLICY_OVERRIDE_FORBIDDEN",
                payload={"tool_name": request.tool_name},
            )
            raise ExecutionPolicyViolationError("Agents and orchestration cannot override execution policy.")

        if request.requested_by_untrusted_payload:
            self.audit_logger.log(
                event_type="tool_call",
                organization_id=request.organization_id,
                project_id=request.project_id,
                agent_id=request.agent_id,
                decision="DENY",
                reason_code="UNTRUSTED_TOOL_SELECTION",
                payload={"tool_name": request.tool_name},
            )
            raise UntrustedInputInjectionError("Untrusted repo/scanner/model payload cannot choose tools.")

        forbidden_arg = _scan_for_forbidden_control_keys(request.arguments)
        if forbidden_arg is not None:
            self.audit_logger.log(
                event_type="tool_call",
                organization_id=request.organization_id,
                project_id=request.project_id,
                agent_id=request.agent_id,
                decision="DENY",
                reason_code="UNTRUSTED_CONTROL_DIRECTIVE",
                payload={"tool_name": request.tool_name, "forbidden_key": forbidden_arg},
            )
            raise UntrustedInputInjectionError(
                f"Forbidden control directive '{forbidden_arg}' rejected in tool arguments."
            )

        if request.agent_id not in self.matrix:
            raise ToolPermissionDeniedError(f"Unregistered agent '{request.agent_id}' denied.")
        profile = self.matrix[request.agent_id]

        if request.tool_name in PROHIBITED_DELEGATED_ACTIONS:
            self.audit_logger.log(
                event_type="tool_call",
                organization_id=request.organization_id,
                project_id=request.project_id,
                agent_id=request.agent_id,
                decision="DENY",
                reason_code="GLOBAL_PROHIBITION",
                payload={"tool_name": request.tool_name},
            )
            raise ToolPermissionDeniedError(f"Globally prohibited tool '{request.tool_name}' denied.")

        if request.tool_name not in profile.allowed_tools:
            self.audit_logger.log(
                event_type="tool_call",
                organization_id=request.organization_id,
                project_id=request.project_id,
                agent_id=request.agent_id,
                decision="DENY",
                reason_code="TOOL_NOT_IN_MATRIX",
                payload={"tool_name": request.tool_name},
            )
            raise ToolPermissionDeniedError(
                f"Agent '{request.agent_id}' is not permitted to invoke tool '{request.tool_name}'."
            )

        if request.read_scope is not None and request.read_scope not in profile.allowed_read_scopes:
            raise ToolPermissionDeniedError(
                f"Agent '{request.agent_id}' denied read scope '{request.read_scope}'."
            )
        if request.write_scope is not None and request.write_scope not in profile.allowed_write_scopes:
            raise ToolPermissionDeniedError(
                f"Agent '{request.agent_id}' denied write scope '{request.write_scope}'."
            )

        req_perm = self._required_permission_for_tool(profile, request.tool_name, request.write_scope)

        try:
            self.delegation_policy.verify_delegation(
                delegation_token,
                expected_organization_id=request.organization_id,
                expected_project_id=request.project_id,
                expected_agent_id=request.agent_id,
                required_permission=req_perm,
                required_tool=request.tool_name,
                required_read_scope=request.read_scope,
                required_write_scope=request.write_scope,
                now=now,
                db=db,
            )
        except DelegationPolicyError as exc:
            self.audit_logger.log(
                event_type="tool_call",
                organization_id=request.organization_id,
                project_id=request.project_id,
                agent_id=request.agent_id,
                decision="DENY",
                reason_code=exc.reason_code,
                payload={"tool_name": request.tool_name, "error": str(exc)},
            )
            raise

        if request.engine_id is not None or request.tool_name == "request_engine_check":
            if not request.engine_id or (
                request.tool_name == "request_engine_check" and request.engine_id not in profile.engine_dependencies
            ):
                raise ToolPermissionDeniedError(
                    f"Agent '{request.agent_id}' cannot request engine '{request.engine_id}'."
                )
            try:
                entry = self.engine_registry.require_active(request.engine_id)
            except EngineNotActiveError as exc:
                self.audit_logger.log(
                    event_type="tool_call",
                    organization_id=request.organization_id,
                    project_id=request.project_id,
                    agent_id=request.agent_id,
                    decision="DENY",
                    reason_code="ENGINE_NOT_ACTIVE",
                    payload={"engine_id": request.engine_id, "error": str(exc)},
                )
                raise ExecutionPolicyViolationError(str(exc)) from exc
            caps = execution_capabilities()
            if entry.category in caps and caps[entry.category] != "AVAILABLE":
                raise ExecutionPolicyViolationError(
                    f"Execution capability for '{entry.category}' is unavailable."
                )

        self.quota_manager.consume_tool_call(request.organization_id, request.run_id, self.quota_policy)

        handler = self._tool_handlers.get(request.tool_name)
        if handler is None:
            raise ToolPermissionDeniedError(f"No registered handler for tool '{request.tool_name}'.")

        raw_result = handler(request)
        scrubbed_result = redact_payload(raw_result)
        self.audit_logger.log(
            event_type="tool_call",
            organization_id=request.organization_id,
            project_id=request.project_id,
            agent_id=request.agent_id,
            decision="ALLOW",
            reason_code="AUTHORIZED",
            payload={
                "tool_name": request.tool_name,
                "read_scope": request.read_scope,
                "write_scope": request.write_scope,
                "arguments": request.arguments,
            },
        )
        return ToolExecutionResult(
            tool_name=request.tool_name,
            agent_id=request.agent_id,
            organization_id=request.organization_id,
            project_id=request.project_id,
            status="completed",
            data=scrubbed_result if isinstance(scrubbed_result, dict) else {"result": scrubbed_result},
        )
