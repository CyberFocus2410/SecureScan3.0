"""GitHub App PR adapter with least-privilege scopes, capability gate, and fake client (WO-13)."""
from __future__ import annotations

from datetime import datetime, timezone
import re
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.evidence.schemas import FindingLifecycleState, redact_evidence_text, sha256_hex
from app.swarm.orchestrator import ApprovalRequest

DEFAULT_FORBIDDEN_BRANCHES: frozenset[str] = frozenset({
    "main",
    "master",
    "develop",
    "release",
    "production",
    "staging",
})

_SAFE_FIX_BRANCH_RE = re.compile(r"^securescan/fix-[a-zA-Z0-9][a-zA-Z0-9._-]{1,80}$")
_AGENT_ACTOR_RE = re.compile(r"^A(?:0[1-9]|1[0-9]|2[0-4])$")

GITHUB_APP_LEAST_PRIVILEGE_SCOPES: MappingProxyType[str, str] = MappingProxyType({
    "contents": "write",
    "pull_requests": "write",
})

FORBIDDEN_GITHUB_APP_SCOPES: frozenset[str] = frozenset({
    "administration",
    "workflows",
    "security_events",
    "members",
    "organization_administration",
    "organization_secrets",
    "actions",
    "packages",
    "pages",
    "deployments",
    "merge",
    "delete_branch",
})


class LiveGitHubWriteDisabledError(PermissionError):
    """Raised when a GitHub write is attempted while live_github_writes capability is OFF."""


class GitHubScopeViolationError(PermissionError):
    """Raised when GitHub App scopes exceed least privilege or target a protected branch."""


class PullRequestPreconditionError(PermissionError):
    """Raised when PR preparation/publish lacks Verified fixed status or human approval."""


class RemediationCapabilities(BaseModel):
    """Capability flags gating live GitHub writes (disabled by default until H1/H2)."""

    model_config = ConfigDict(extra="forbid")

    live_github_writes: bool = False


class GitHubAppConfig(BaseModel):
    """Least-privilege GitHub App installation metadata (never stores raw private keys)."""

    model_config = ConfigDict(extra="forbid")

    app_id: str = Field(..., min_length=1)
    installation_id: str = Field(..., min_length=1)
    permissions: dict[str, str] = Field(
        default_factory=lambda: dict(GITHUB_APP_LEAST_PRIVILEGE_SCOPES)
    )
    default_draft: bool = True


def validate_github_app_permissions(permissions: dict[str, str]) -> None:
    """Enforce least-privilege GitHub App scopes (contents:write, pull_requests:write only)."""
    if not permissions:
        raise GitHubScopeViolationError("GitHub App permissions cannot be empty.")

    normalized = {str(k).strip().lower(): str(v).strip().lower() for k, v in permissions.items()}
    for scope in normalized:
        if scope in FORBIDDEN_GITHUB_APP_SCOPES or scope not in GITHUB_APP_LEAST_PRIVILEGE_SCOPES:
            raise GitHubScopeViolationError(
                f"GitHub App scope '{scope}' violates least-privilege remediation policy."
            )

    for req_scope, req_level in GITHUB_APP_LEAST_PRIVILEGE_SCOPES.items():
        if normalized.get(req_scope) != req_level:
            raise GitHubScopeViolationError(
                f"GitHub App must grant '{req_scope}:{req_level}' (got {normalized.get(req_scope)!r})."
            )


def validate_fix_branch_name(branch_name: str) -> str:
    """Enforce isolated fix branch naming and forbid direct writes to default branches."""
    cleaned = (branch_name or "").strip()
    if cleaned.lower() in DEFAULT_FORBIDDEN_BRANCHES:
        raise GitHubScopeViolationError(f"Direct PR branch '{cleaned}' on default branch is prohibited.")
    if ".." in cleaned or "@{" in cleaned or not _SAFE_FIX_BRANCH_RE.match(cleaned):
        raise GitHubScopeViolationError(
            f"Remediation branch '{cleaned}' must match 'securescan/fix-<id>'."
        )
    return cleaned


class PullRequestPayload(BaseModel):
    """Prepared, secret-redacted PR payload bound to verified evidence & human approval."""

    model_config = ConfigDict(extra="forbid")

    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    finding_id: str = Field(..., min_length=1)
    patch_id: str = Field(..., min_length=1)
    approval_id: str = Field(..., min_length=1)
    approved_by_user_id: str = Field(..., min_length=1)
    repo_owner: str = Field(..., min_length=1)
    repo_name: str = Field(..., min_length=1)
    base_branch: str = Field(default="main", min_length=1)
    head_branch: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    body: str = Field(..., min_length=1)
    commit_message: str = Field(..., min_length=1)
    unified_diff: str = Field(..., min_length=1)
    patch_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    draft: bool = True

    @field_validator("title", "body", "commit_message", "unified_diff", mode="before")
    @classmethod
    def _redact_pr_text(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


class GitHubPrPublishResult(BaseModel):
    """Structured result returned by GitHubAppPrAdapter."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["PREPARED_DRY_RUN", "CREATED", "REFUSED", "ERROR"]
    head_branch: str
    base_branch: str
    pr_number: int | None = None
    pr_url: str | None = None
    commit_sha: str | None = None
    is_draft: bool = True
    live_write_attempted: bool = False
    message: str

    @field_validator("message", mode="before")
    @classmethod
    def _redact_msg(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


@runtime_checkable
class GitHubClientProtocol(Protocol):
    """Protocol implemented by RecordedFakeGitHubClient (and future H1/H2 GitHub App client)."""

    def create_branch(self, *, owner: str, repo: str, branch: str, from_branch: str) -> dict[str, Any]:
        ...

    def commit_patch(
        self,
        *,
        owner: str,
        repo: str,
        branch: str,
        commit_message: str,
        unified_diff: str,
        patch_sha256: str,
    ) -> dict[str, Any]:
        ...

    def create_pull_request(
        self,
        *,
        owner: str,
        repo: str,
        head: str,
        base: str,
        title: str,
        body: str,
        draft: bool,
    ) -> dict[str, Any]:
        ...


class RecordedFakeGitHubClient:
    """Deterministic in-memory GitHub client for offline tests (zero network calls)."""

    def __init__(
        self,
        *,
        fail_on: Literal["create_branch", "commit_patch", "create_pull_request"] | None = None,
        failure_message: str = "Simulated GitHub API error",
    ) -> None:
        self.fail_on = fail_on
        self.failure_message = failure_message
        self.recorded_calls: list[dict[str, Any]] = []
        self.branches: dict[str, str] = {}
        self.pull_requests: list[dict[str, Any]] = []

    def create_branch(self, *, owner: str, repo: str, branch: str, from_branch: str) -> dict[str, Any]:
        call = {
            "action": "create_branch",
            "owner": owner,
            "repo": repo,
            "branch": branch,
            "from_branch": from_branch,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        self.recorded_calls.append(call)
        if self.fail_on == "create_branch":
            raise RuntimeError(self.failure_message)
        ref = f"refs/heads/{branch}"
        sha = sha256_hex(f"{owner}/{repo}:{from_branch}:{branch}")[:40]
        self.branches[ref] = sha
        return {"ref": ref, "sha": sha}

    def commit_patch(
        self,
        *,
        owner: str,
        repo: str,
        branch: str,
        commit_message: str,
        unified_diff: str,
        patch_sha256: str,
    ) -> dict[str, Any]:
        call = {
            "action": "commit_patch",
            "owner": owner,
            "repo": repo,
            "branch": branch,
            "commit_message": redact_evidence_text(commit_message),
            "patch_sha256": patch_sha256,
            "diff_bytes": len(unified_diff.encode("utf-8")),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        self.recorded_calls.append(call)
        if self.fail_on == "commit_patch":
            raise RuntimeError(self.failure_message)
        commit_sha = sha256_hex(f"{owner}/{repo}:{branch}:{patch_sha256}")[:40]
        return {"commit_sha": commit_sha, "branch": branch}

    def create_pull_request(
        self,
        *,
        owner: str,
        repo: str,
        head: str,
        base: str,
        title: str,
        body: str,
        draft: bool,
    ) -> dict[str, Any]:
        call = {
            "action": "create_pull_request",
            "owner": owner,
            "repo": repo,
            "head": head,
            "base": base,
            "title": redact_evidence_text(title),
            "body": redact_evidence_text(body),
            "draft": draft,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        self.recorded_calls.append(call)
        if self.fail_on == "create_pull_request":
            raise RuntimeError(self.failure_message)
        pr_number = len(self.pull_requests) + 1
        pr_url = f"https://github.com/{owner}/{repo}/pull/{pr_number}"
        record = {
            "number": pr_number,
            "html_url": pr_url,
            "head": head,
            "base": base,
            "title": redact_evidence_text(title),
            "draft": draft,
            "merged": False,
        }
        self.pull_requests.append(record)
        return record


class GitHubAppPrAdapter:
    """Creates least-privilege draft PRs strictly after Verified fixed + human approval."""

    def __init__(
        self,
        *,
        capabilities: RemediationCapabilities | None = None,
        app_config: GitHubAppConfig | None = None,
        client: GitHubClientProtocol | None = None,
    ) -> None:
        self.capabilities = capabilities or RemediationCapabilities(live_github_writes=False)
        self.app_config = app_config or GitHubAppConfig(
            app_id="securescan-remediation-app",
            installation_id="inst-unconfigured",
        )
        validate_github_app_permissions(self.app_config.permissions)
        self.client = client

    @staticmethod
    def _enforce_preconditions(
        *,
        lifecycle_state: FindingLifecycleState,
        approval: ApprovalRequest | None,
        organization_id: str,
        project_id: str,
        finding_id: str,
        patch_id: str,
    ) -> ApprovalRequest:
        if lifecycle_state != FindingLifecycleState.VERIFIED_FIXED:
            raise PullRequestPreconditionError(
                f"PR preparation requires lifecycle state 'Verified fixed', got '{lifecycle_state.value}'."
            )
        if approval is None:
            raise PullRequestPreconditionError("Human approval record is required before PR creation.")
        if approval.organization_id != organization_id or approval.project_id != project_id:
            raise PullRequestPreconditionError("Cross-tenant approval record rejected for PR.")
        if approval.finding_id != finding_id or approval.patch_id != patch_id:
            raise PullRequestPreconditionError("Approval record does not match finding_id/patch_id.")
        if approval.status != "APPROVED":
            raise PullRequestPreconditionError(
                f"PR creation blocked: approval status is '{approval.status}', not 'APPROVED'."
            )
        uid = (approval.decided_by_user_id or "").strip()
        if not uid or _AGENT_ACTOR_RE.match(uid) or uid.lower().startswith(("agent-", "svc-")):
            raise PullRequestPreconditionError("PR approval must carry a valid non-agent human user ID.")
        if uid == approval.proposed_by_agent_id or uid == approval.requested_by_actor_id:
            raise PullRequestPreconditionError("Self-approved remediation cannot open a PR.")
        return approval

    def prepare_pull_request(
        self,
        *,
        organization_id: str,
        project_id: str,
        finding_id: str,
        patch_id: str,
        lifecycle_state: FindingLifecycleState,
        approval: ApprovalRequest | None,
        repo_owner: str,
        repo_name: str,
        title: str,
        body: str,
        commit_message: str,
        unified_diff: str,
        patch_sha256: str,
        base_branch: str = "main",
        head_branch: str | None = None,
    ) -> PullRequestPayload:
        """Build a validated, redacted PR payload without touching GitHub."""
        validate_github_app_permissions(self.app_config.permissions)
        approved = self._enforce_preconditions(
            lifecycle_state=lifecycle_state,
            approval=approval,
            organization_id=organization_id,
            project_id=project_id,
            finding_id=finding_id,
            patch_id=patch_id,
        )
        safe_id = re.sub(r"[^a-zA-Z0-9._-]", "-", finding_id[:16]).strip("-") or "fix"
        branch = validate_fix_branch_name(head_branch or f"securescan/fix-{safe_id}")
        if not unified_diff or not unified_diff.strip():
            raise PullRequestPreconditionError("Cannot prepare PR with empty unified diff.")

        return PullRequestPayload(
            organization_id=organization_id,
            project_id=project_id,
            finding_id=finding_id,
            patch_id=patch_id,
            approval_id=approved.approval_id,
            approved_by_user_id=approved.decided_by_user_id or "",
            repo_owner=repo_owner,
            repo_name=repo_name,
            base_branch=base_branch,
            head_branch=branch,
            title=title,
            body=body,
            commit_message=commit_message,
            unified_diff=unified_diff,
            patch_sha256=patch_sha256,
            draft=self.app_config.default_draft,
        )

    def publish_pull_request(
        self,
        payload: PullRequestPayload,
        *,
        approval: ApprovalRequest | None,
        lifecycle_state: FindingLifecycleState,
    ) -> GitHubPrPublishResult:
        """Execute branch + commit + draft PR via injected client when capability flag is enabled.

        Refuses ALL writes when `capabilities.live_github_writes` is False (default).
        """
        validate_github_app_permissions(self.app_config.permissions)
        validate_fix_branch_name(payload.head_branch)
        self._enforce_preconditions(
            lifecycle_state=lifecycle_state,
            approval=approval,
            organization_id=payload.organization_id,
            project_id=payload.project_id,
            finding_id=payload.finding_id,
            patch_id=payload.patch_id,
        )

        if not self.capabilities.live_github_writes:
            raise LiveGitHubWriteDisabledError(
                "GitHub writes are disabled by capability gate (live_github_writes=False; H1/H2 GitHub App required)."
            )

        if self.client is None:
            raise LiveGitHubWriteDisabledError(
                "Live GitHub App HTTP client is not provisioned (H1/H2 installation credentials required)."
            )

        try:
            self.client.create_branch(
                owner=payload.repo_owner,
                repo=payload.repo_name,
                branch=payload.head_branch,
                from_branch=payload.base_branch,
            )
            commit_res = self.client.commit_patch(
                owner=payload.repo_owner,
                repo=payload.repo_name,
                branch=payload.head_branch,
                commit_message=payload.commit_message,
                unified_diff=payload.unified_diff,
                patch_sha256=payload.patch_sha256,
            )
            pr_res = self.client.create_pull_request(
                owner=payload.repo_owner,
                repo=payload.repo_name,
                head=payload.head_branch,
                base=payload.base_branch,
                title=payload.title,
                body=payload.body,
                draft=payload.draft,
            )
        except Exception as exc:
            return GitHubPrPublishResult(
                status="ERROR",
                head_branch=payload.head_branch,
                base_branch=payload.base_branch,
                is_draft=payload.draft,
                live_write_attempted=True,
                message=f"GitHub PR creation failed: {exc}",
            )

        pr_num = pr_res.get("number")
        pr_url = pr_res.get("html_url")
        if not pr_num or not pr_url:
            return GitHubPrPublishResult(
                status="ERROR",
                head_branch=payload.head_branch,
                base_branch=payload.base_branch,
                is_draft=payload.draft,
                live_write_attempted=True,
                message="GitHub client response missing PR number or html_url.",
            )

        return GitHubPrPublishResult(
            status="CREATED",
            head_branch=payload.head_branch,
            base_branch=payload.base_branch,
            pr_number=int(pr_num),
            pr_url=str(pr_url),
            commit_sha=commit_res.get("commit_sha"),
            is_draft=bool(pr_res.get("draft", payload.draft)),
            live_write_attempted=True,
            message=f"Created draft PR #{pr_num} on {payload.head_branch}.",
        )
