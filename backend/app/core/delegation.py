"""Centralized time-limited, narrowly-scoped delegation policy for non-human principals (WO-06).

Enforces AGENTS.md Invariant #6 ("Agents cannot expand authority"):
- Only an active HUMAN_USER may issue a delegation.
- Agents/services NEVER exceed RoleKey.AGENT_RESTRICTED / RoleKey.SERVICE_WORKER ceilings.
- Delegated permissions NEVER exceed the delegator's effective project permissions (verified via RBAC).
- Every delegation is strictly bound to (organization_id, project_id, agent_id, tools, read/write scopes)
  with a short bounded TTL, HMAC-SHA256 integrity signature, and immediate revocation support.
- Sub-delegation and TTL extension by agents are unconditionally prohibited.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
import threading
from typing import Iterable, Optional

from sqlalchemy.orm import Session

from app.authorization.engine import authorize
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import (
    Permission,
    PrincipalType,
    RoleKey,
    permissions_for_role,
)

MAX_DELEGATION_TTL_SECONDS = 900
DEFAULT_DELEGATION_TTL_SECONDS = 300

AGENT_PERMISSION_CEILING: frozenset[Permission] = permissions_for_role(RoleKey.AGENT_RESTRICTED.value)
SERVICE_PERMISSION_CEILING: frozenset[Permission] = permissions_for_role(RoleKey.SERVICE_WORKER.value)

PROHIBITED_DELEGATED_ACTIONS: frozenset[str] = frozenset({
    "host_terminal",
    "shell_exec",
    "subprocess_host",
    "raw_vault_access",
    "grant_scope",
    "widen_scope",
    "subdelegate",
    "approve_remediation",
    "self_approve",
    "override_execution_policy",
    "override_release_gate",
    "merge_pr",
    "deploy_production",
    "unapproved_llm_egress",
    "unverified_engine_exec",
})


class DelegationPolicyError(PermissionError):
    """Raised when issuing, verifying, or extending a delegation violates security policy."""

    def __init__(self, message: str, *, reason_code: str = "DELEGATION_DENIED") -> None:
        super().__init__(message)
        self.reason_code = reason_code


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class AgentDelegationToken:
    """Immutable, HMAC-signed, time-limited capability grant for an agent or service identity."""

    delegation_id: str
    agent_id: str
    principal_type: PrincipalType
    organization_id: str
    project_id: str
    delegator_user_id: str
    permissions: frozenset[Permission]
    allowed_tools: frozenset[str]
    read_scopes: frozenset[str]
    write_scopes: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    ttl_seconds: int
    signature: str

    def canonical_payload(self) -> str:
        perms = ",".join(sorted(p.value for p in self.permissions))
        tools = ",".join(sorted(self.allowed_tools))
        reads = ",".join(sorted(self.read_scopes))
        writes = ",".join(sorted(self.write_scopes))
        return "|".join([
            self.delegation_id,
            self.agent_id,
            self.principal_type.value,
            self.organization_id,
            self.project_id,
            self.delegator_user_id,
            perms,
            tools,
            reads,
            writes,
            str(int(self.issued_at.timestamp())),
            str(int(self.expires_at.timestamp())),
            str(self.ttl_seconds),
        ])

    def to_principal(self) -> AuthenticatedPrincipal:
        return AuthenticatedPrincipal(
            user_id=self.agent_id,
            principal_type=self.principal_type,
            is_active=True,
        )


class DelegationPolicy:
    """Issues, verifies, and revokes bounded agent/service delegations."""

    def __init__(self, signing_key: bytes | None = None) -> None:
        self._key = signing_key or secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._revoked_delegations: set[str] = set()
        self._revoked_tenants: set[str] = set()
        self._revoked_agents: set[tuple[str, str]] = set()  # (organization_id, agent_id)

    def _sign(self, payload: str) -> str:
        return hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def issue_delegation(
        self,
        *,
        delegator_principal: AuthenticatedPrincipal,
        agent_id: str,
        organization_id: str,
        project_id: str,
        requested_permissions: Iterable[Permission | str],
        allowed_tools: Iterable[str],
        read_scopes: Iterable[str],
        write_scopes: Iterable[str],
        ttl_seconds: int = DEFAULT_DELEGATION_TTL_SECONDS,
        max_ttl_seconds: int = MAX_DELEGATION_TTL_SECONDS,
        principal_type: PrincipalType = PrincipalType.AGENT_PRINCIPAL,
        profile_allowed_tools: Optional[frozenset[str]] = None,
        profile_read_scopes: Optional[frozenset[str]] = None,
        profile_write_scopes: Optional[frozenset[str]] = None,
        db: Optional[Session] = None,
        now: Optional[datetime] = None,
    ) -> AgentDelegationToken:
        """Issue a time-limited scoped delegation after enforcing human-only and ceiling checks."""
        if delegator_principal is None or not delegator_principal.is_active:
            raise DelegationPolicyError(
                "Delegator principal is missing or inactive.",
                reason_code="DELEGATOR_INACTIVE",
            )
        if delegator_principal.principal_type != PrincipalType.HUMAN_USER:
            raise DelegationPolicyError(
                "Only an active human user may issue an agent/service delegation.",
                reason_code="NON_HUMAN_DELEGATOR_FORBIDDEN",
            )
        if principal_type not in (PrincipalType.AGENT_PRINCIPAL, PrincipalType.SERVICE_PRINCIPAL):
            raise DelegationPolicyError(
                "Delegations may only be issued for agent or service principals.",
                reason_code="INVALID_DELEGATED_PRINCIPAL_TYPE",
            )
        if not agent_id or not agent_id.strip():
            raise DelegationPolicyError("agent_id is required.", reason_code="AGENT_ID_REQUIRED")
        if not organization_id or not organization_id.strip() or not project_id or not project_id.strip():
            raise DelegationPolicyError(
                "Both organization_id and project_id are required for scoped delegation.",
                reason_code="TENANT_SCOPE_REQUIRED",
            )

        effective_max_ttl = min(int(max_ttl_seconds), MAX_DELEGATION_TTL_SECONDS)
        if ttl_seconds <= 0 or ttl_seconds > effective_max_ttl:
            raise DelegationPolicyError(
                f"Delegation TTL {ttl_seconds}s outside allowed bounds [1, {effective_max_ttl}]s.",
                reason_code="DELEGATION_TTL_EXCEEDED",
            )

        ceiling = (
            AGENT_PERMISSION_CEILING
            if principal_type == PrincipalType.AGENT_PRINCIPAL
            else SERVICE_PERMISSION_CEILING
        )

        parsed_perms: set[Permission] = set()
        for raw_perm in requested_permissions:
            try:
                perm = raw_perm if isinstance(raw_perm, Permission) else Permission(str(raw_perm))
            except ValueError as exc:
                raise DelegationPolicyError(
                    f"Unknown permission '{raw_perm}' in delegation request.",
                    reason_code="UNKNOWN_PERMISSION",
                ) from exc
            if perm not in ceiling:
                raise DelegationPolicyError(
                    f"Permission '{perm.value}' exceeds {principal_type.value} ceiling.",
                    reason_code="PERMISSION_CEILING_EXCEEDED",
                )
            parsed_perms.add(perm)

        if not parsed_perms:
            raise DelegationPolicyError(
                "At least one bounded permission is required.",
                reason_code="EMPTY_PERMISSIONS",
            )

        if db is not None:
            for perm in parsed_perms:
                dec = authorize(
                    db,
                    AuthorizationRequest(
                        principal=delegator_principal,
                        permission=perm,
                        organization_id=organization_id,
                        project_id=project_id,
                        resource_type="agent_delegation",
                        resource_id=agent_id,
                    ),
                )
                if not dec.allowed:
                    raise DelegationPolicyError(
                        f"Delegator lacks '{perm.value}' in project '{project_id}': {dec.reason_code}",
                        reason_code=dec.reason_code,
                    )

        clean_tools = frozenset(t.strip() for t in allowed_tools if t and t.strip())
        clean_reads = frozenset(s.strip() for s in read_scopes if s and s.strip())
        clean_writes = frozenset(s.strip() for s in write_scopes if s and s.strip())

        for token_item in clean_tools | clean_reads | clean_writes:
            if token_item in PROHIBITED_DELEGATED_ACTIONS:
                raise DelegationPolicyError(
                    f"Prohibited action/scope '{token_item}' cannot be delegated.",
                    reason_code="PROHIBITED_ACTION",
                )

        if profile_allowed_tools is not None and not clean_tools.issubset(profile_allowed_tools):
            extra = sorted(clean_tools - profile_allowed_tools)
            raise DelegationPolicyError(
                f"Requested tools {extra} exceed agent profile allowlist.",
                reason_code="TOOL_SCOPE_EXCEEDED",
            )
        if profile_read_scopes is not None and not clean_reads.issubset(profile_read_scopes):
            extra = sorted(clean_reads - profile_read_scopes)
            raise DelegationPolicyError(
                f"Requested read scopes {extra} exceed agent profile allowlist.",
                reason_code="READ_SCOPE_EXCEEDED",
            )
        if profile_write_scopes is not None and not clean_writes.issubset(profile_write_scopes):
            extra = sorted(clean_writes - profile_write_scopes)
            raise DelegationPolicyError(
                f"Requested write scopes {extra} exceed agent profile allowlist.",
                reason_code="WRITE_SCOPE_EXCEEDED",
            )

        issued_at = (now or _utc_now()).replace(microsecond=0)
        expires_at = issued_at + timedelta(seconds=ttl_seconds)
        delegation_id = f"del-{secrets.token_hex(12)}"

        unsigned = AgentDelegationToken(
            delegation_id=delegation_id,
            agent_id=agent_id.strip(),
            principal_type=principal_type,
            organization_id=organization_id.strip(),
            project_id=project_id.strip(),
            delegator_user_id=delegator_principal.user_id,
            permissions=frozenset(parsed_perms),
            allowed_tools=clean_tools,
            read_scopes=clean_reads,
            write_scopes=clean_writes,
            issued_at=issued_at,
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
            signature="",
        )
        sig = self._sign(unsigned.canonical_payload())
        return AgentDelegationToken(
            delegation_id=unsigned.delegation_id,
            agent_id=unsigned.agent_id,
            principal_type=unsigned.principal_type,
            organization_id=unsigned.organization_id,
            project_id=unsigned.project_id,
            delegator_user_id=unsigned.delegator_user_id,
            permissions=unsigned.permissions,
            allowed_tools=unsigned.allowed_tools,
            read_scopes=unsigned.read_scopes,
            write_scopes=unsigned.write_scopes,
            issued_at=unsigned.issued_at,
            expires_at=unsigned.expires_at,
            ttl_seconds=unsigned.ttl_seconds,
            signature=sig,
        )

    def verify_delegation(
        self,
        token: AgentDelegationToken,
        *,
        expected_organization_id: str,
        expected_project_id: str,
        expected_agent_id: str,
        required_permission: Optional[Permission] = None,
        required_tool: Optional[str] = None,
        required_read_scope: Optional[str] = None,
        required_write_scope: Optional[str] = None,
        now: Optional[datetime] = None,
        db: Optional[Session] = None,
    ) -> AgentDelegationToken:
        """Verify cryptographic signature, revocation, TTL expiry, tenant/agent binding, and scopes."""
        if token is None:
            raise DelegationPolicyError("Missing delegation token.", reason_code="DELEGATION_MISSING")

        expected_sig = self._sign(token.canonical_payload())
        if not hmac.compare_digest(token.signature, expected_sig):
            raise DelegationPolicyError("Invalid delegation token signature.", reason_code="DELEGATION_TAMPERED")

        with self._lock:
            if token.delegation_id in self._revoked_delegations:
                raise DelegationPolicyError("Delegation token has been revoked.", reason_code="DELEGATION_REVOKED")
            if token.organization_id in self._revoked_tenants:
                raise DelegationPolicyError(
                    "Tenant delegations have been revoked.",
                    reason_code="TENANT_DELEGATIONS_REVOKED",
                )
            if (token.organization_id, token.agent_id) in self._revoked_agents:
                raise DelegationPolicyError(
                    f"Delegations for agent '{token.agent_id}' have been revoked.",
                    reason_code="AGENT_DELEGATIONS_REVOKED",
                )

        if token.organization_id != expected_organization_id or token.project_id != expected_project_id:
            raise DelegationPolicyError(
                "Cross-tenant or cross-project delegation token rejected.",
                reason_code="TENANT_MISMATCH",
            )
        if token.agent_id != expected_agent_id:
            raise DelegationPolicyError(
                f"Delegation token bound to '{token.agent_id}', cannot be used by '{expected_agent_id}'.",
                reason_code="AGENT_MISMATCH",
            )

        current = now or _utc_now()
        if current >= token.expires_at:
            raise DelegationPolicyError("Delegation token has expired.", reason_code="DELEGATION_EXPIRED")

        ceiling = (
            AGENT_PERMISSION_CEILING
            if token.principal_type == PrincipalType.AGENT_PRINCIPAL
            else SERVICE_PERMISSION_CEILING
        )
        if not token.permissions.issubset(ceiling):
            raise DelegationPolicyError(
                "Delegation token exceeds role ceiling.",
                reason_code="PERMISSION_CEILING_EXCEEDED",
            )

        if required_permission is not None:
            if required_permission not in token.permissions:
                raise DelegationPolicyError(
                    f"Delegation lacks required permission '{required_permission.value}'.",
                    reason_code="DELEGATED_PERMISSION_MISSING",
                )
            if db is not None:
                dec = authorize(
                    db,
                    AuthorizationRequest(
                        principal=token.to_principal(),
                        permission=required_permission,
                        organization_id=token.organization_id,
                        project_id=token.project_id,
                        resource_type="swarm_tool",
                        resource_id=required_tool or token.agent_id,
                        delegated_permissions=token.permissions,
                        delegator_user_id=token.delegator_user_id,
                    ),
                )
                if not dec.allowed:
                    raise DelegationPolicyError(
                        f"Central authorization denied delegated call: {dec.reason_code}",
                        reason_code=dec.reason_code,
                    )

        if required_tool is not None:
            if required_tool in PROHIBITED_DELEGATED_ACTIONS or required_tool not in token.allowed_tools:
                raise DelegationPolicyError(
                    f"Tool '{required_tool}' is not permitted by delegation.",
                    reason_code="TOOL_NOT_DELEGATED",
                )
        if required_read_scope is not None and required_read_scope not in token.read_scopes:
            raise DelegationPolicyError(
                f"Read scope '{required_read_scope}' is not permitted by delegation.",
                reason_code="READ_SCOPE_NOT_DELEGATED",
            )
        if required_write_scope is not None and required_write_scope not in token.write_scopes:
            raise DelegationPolicyError(
                f"Write scope '{required_write_scope}' is not permitted by delegation.",
                reason_code="WRITE_SCOPE_NOT_DELEGATED",
            )

        return token

    def subdelegate(self, parent_token: AgentDelegationToken, **_: object) -> AgentDelegationToken:
        """Explicitly prohibit agents/services from issuing child delegations or extending TTL."""
        raise DelegationPolicyError(
            f"Principal '{parent_token.agent_id}' cannot sub-delegate, widen scope, or extend TTL.",
            reason_code="SUBDELEGATION_FORBIDDEN",
        )

    def revoke_delegation(self, delegation_id: str) -> None:
        with self._lock:
            self._revoked_delegations.add(delegation_id)

    def revoke_agent(self, organization_id: str, agent_id: str) -> None:
        with self._lock:
            self._revoked_agents.add((organization_id, agent_id))

    def revoke_tenant(self, organization_id: str) -> None:
        with self._lock:
            self._revoked_tenants.add(organization_id)
