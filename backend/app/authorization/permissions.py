"""Initial domain-level permission catalog and role contracts (Phase 02.1).

Phase 02.1 defines the permission vocabulary and least-privilege role defaults
as foundational contracts for Phase 02.4 RBAC enforcement. Defining a
permission identifier does NOT enable unavailable assessment engines or
bypass Phase 01 execution-denial safeguards (INV-01).
"""
from enum import StrEnum
from types import MappingProxyType


class PrincipalType(StrEnum):
    HUMAN_USER = "human_user"
    SERVICE_PRINCIPAL = "service_principal"
    AGENT_PRINCIPAL = "agent_principal"


class Permission(StrEnum):
    ORG_READ = "org:read"
    ORG_ADMIN = "org:admin"
    MEMBERSHIP_MANAGE = "membership:manage"
    PROJECT_READ = "project:read"
    PROJECT_ADMIN = "project:admin"
    REPOSITORY_READ = "repository:read"
    REPOSITORY_INGEST = "repository:ingest"
    ASSESSMENT_READ = "assessment:read"
    ASSESSMENT_EXECUTE = "assessment:execute"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_EXPORT = "evidence:export"
    REPORT_READ = "report:read"
    REMEDIATION_PROPOSE = "remediation:propose"
    REMEDIATION_APPROVE = "remediation:approve"
    CREDENTIAL_ADMIN = "credential:admin"
    INTEGRATION_ADMIN = "integration:admin"
    AUDIT_LOG_READ = "audit_log:read"


class RoleKey(StrEnum):
    # Human organization/project roles
    ORG_OWNER = "org_owner"
    ORG_ADMIN = "org_admin"
    SECURITY_ENGINEER = "security_engineer"
    DEVELOPER = "developer"
    AUDITOR = "auditor"
    VIEWER = "viewer"
    # Non-human principals (strictly separated from human admin roles)
    SERVICE_WORKER = "service_worker"
    AGENT_RESTRICTED = "agent_restricted"


_HUMAN_READ_BASE = frozenset({
    Permission.ORG_READ,
    Permission.PROJECT_READ,
    Permission.REPOSITORY_READ,
    Permission.ASSESSMENT_READ,
    Permission.EVIDENCE_READ,
    Permission.REPORT_READ,
})

ROLE_PERMISSION_CATALOG: MappingProxyType[RoleKey, frozenset[Permission]] = MappingProxyType({
    RoleKey.ORG_OWNER: frozenset(Permission),
    RoleKey.ORG_ADMIN: frozenset({
        Permission.ORG_READ,
        Permission.ORG_ADMIN,
        Permission.MEMBERSHIP_MANAGE,
        Permission.PROJECT_READ,
        Permission.PROJECT_ADMIN,
        Permission.REPOSITORY_READ,
        Permission.REPOSITORY_INGEST,
        Permission.ASSESSMENT_READ,
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_EXPORT,
        Permission.REPORT_READ,
        Permission.CREDENTIAL_ADMIN,
        Permission.INTEGRATION_ADMIN,
        Permission.AUDIT_LOG_READ,
    }),
    RoleKey.SECURITY_ENGINEER: frozenset({
        *_HUMAN_READ_BASE,
        Permission.REPOSITORY_INGEST,
        Permission.ASSESSMENT_EXECUTE,
        Permission.EVIDENCE_EXPORT,
        Permission.REMEDIATION_PROPOSE,
        Permission.REMEDIATION_APPROVE,
    }),
    RoleKey.DEVELOPER: frozenset({
        *_HUMAN_READ_BASE,
        Permission.REPOSITORY_INGEST,
        Permission.REMEDIATION_PROPOSE,
    }),
    RoleKey.AUDITOR: frozenset({
        *_HUMAN_READ_BASE,
        Permission.EVIDENCE_EXPORT,
        Permission.AUDIT_LOG_READ,
    }),
    RoleKey.VIEWER: _HUMAN_READ_BASE,
    RoleKey.SERVICE_WORKER: frozenset({
        Permission.PROJECT_READ,
        Permission.REPOSITORY_READ,
        Permission.ASSESSMENT_READ,
        Permission.EVIDENCE_READ,
    }),
    # Agents never inherit human admin, credential, approval, or unrestricted execution rights.
    RoleKey.AGENT_RESTRICTED: frozenset({
        Permission.PROJECT_READ,
        Permission.REPOSITORY_READ,
        Permission.ASSESSMENT_READ,
        Permission.EVIDENCE_READ,
        Permission.REMEDIATION_PROPOSE,
    }),
})


def permissions_for_role(role_key: str) -> frozenset[Permission]:
    """Return the immutable permission set for a known role key, or empty set."""
    try:
        return ROLE_PERMISSION_CATALOG[RoleKey(role_key)]
    except ValueError:
        return frozenset()


HUMAN_ROLE_KEYS: frozenset[RoleKey] = frozenset({
    RoleKey.ORG_OWNER,
    RoleKey.ORG_ADMIN,
    RoleKey.SECURITY_ENGINEER,
    RoleKey.DEVELOPER,
    RoleKey.AUDITOR,
    RoleKey.VIEWER,
})

NON_HUMAN_ROLE_KEYS: frozenset[RoleKey] = frozenset({
    RoleKey.SERVICE_WORKER,
    RoleKey.AGENT_RESTRICTED,
})

ORG_SCOPED_PERMISSIONS: frozenset[Permission] = frozenset({
    Permission.ORG_READ,
    Permission.ORG_ADMIN,
    Permission.MEMBERSHIP_MANAGE,
    Permission.CREDENTIAL_ADMIN,
    Permission.INTEGRATION_ADMIN,
    Permission.AUDIT_LOG_READ,
})

PROJECT_SCOPED_PERMISSIONS: frozenset[Permission] = frozenset({
    Permission.PROJECT_READ,
    Permission.PROJECT_ADMIN,
    Permission.REPOSITORY_READ,
    Permission.REPOSITORY_INGEST,
    Permission.ASSESSMENT_READ,
    Permission.ASSESSMENT_EXECUTE,
    Permission.EVIDENCE_READ,
    Permission.EVIDENCE_EXPORT,
    Permission.REPORT_READ,
    Permission.REMEDIATION_PROPOSE,
    Permission.REMEDIATION_APPROVE,
})

# Org owners/admins can govern project lifecycle & memberships in their own org,
# but operational project permissions (repos, assessments, evidence, remediation)
# require explicit ProjectMembershipModel assignment.
ORG_GOVERNANCE_PROJECT_PERMISSIONS: frozenset[Permission] = frozenset({
    Permission.PROJECT_READ,
    Permission.PROJECT_ADMIN,
    Permission.MEMBERSHIP_MANAGE,
})

EXECUTION_GATED_PERMISSIONS: frozenset[Permission] = frozenset({
    Permission.ASSESSMENT_EXECUTE,
    Permission.REPOSITORY_INGEST,
})
