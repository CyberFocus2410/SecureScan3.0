"""Integration tests for the end-to-end Verified Remediation Pipeline (WO-13)."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.membership_service import bootstrap_organization_with_owner
from app.authorization.permissions import PrincipalType, RoleKey
from app.authorization.resource_isolation import create_tenant_project
from app.core.db import Base
from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    sha256_hex,
)
from app.execution.engine_registry import EngineRegistry, EngineState
from app.remediation.github_pr import (
    GitHubAppPrAdapter,
    LiveGitHubWriteDisabledError,
    PullRequestPreconditionError,
    RecordedFakeGitHubClient,
    RemediationCapabilities,
)
from app.remediation.pipeline import (
    PatchPlan,
    RemediationPolicyError,
    VerifiedRemediationPipeline,
)
from app.remediation.retest import (
    CodePatchSpec,
    ConfigChangeSpec,
    DependencyUpdateSpec,
)
from app.sandbox.base import SandboxEngine
from app.services.platform_foundation import add_organization_membership, add_project_membership, create_user
from app.swarm.orchestrator import ApprovalDecisionError, ApprovalWorkflowStore

pytestmark = pytest.mark.remediation


class DeterministicToolSandbox(SandboxEngine):
    """Deterministic WO-07 sandbox returning clean/failing outputs for Ruff, mypy, and pytest."""

    def __init__(
        self,
        *,
        ruff_res: tuple[int, str, str] = (0, "[]", ""),
        mypy_res: tuple[int, str, str] = (0, "", ""),
        pytest_res: tuple[int, str, str] = (
            0,
            '<testsuite tests="2" failures="0"><testcase classname="tests.test_app" name="test_ok" time="0.01"/></testsuite>',
            "",
        ),
        raise_on_pytest: Exception | None = None,
    ) -> None:
        self._ruff_res = ruff_res
        self._mypy_res = mypy_res
        self._pytest_res = pytest_res
        self._raise_on_pytest = raise_on_pytest

    @property
    def name(self) -> str:
        return "docker"

    def is_available(self) -> bool:
        return True

    def execute(self, cmd, worktree_dir, timeout_seconds=None, limits_override=None):
        joined = " ".join(cmd)
        if "ruff" in joined:
            return (*self._ruff_res, 8)
        if "mypy" in joined:
            return (*self._mypy_res, 10)
        if "pytest" in joined:
            if self._raise_on_pytest is not None:
                raise self._raise_on_pytest
            return (*self._pytest_res, 15)
        return 0, "", "", 5


def _human(user_id: str) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(user_id=user_id, principal_type=PrincipalType.HUMAN_USER, is_active=True)


def _agent_principal(agent_id: str) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(user_id=agent_id, principal_type=PrincipalType.AGENT_PRINCIPAL, is_active=True)


def _active_registry(tmp_path: Path, *engine_ids: str) -> EngineRegistry:
    reg_path = tmp_path / "registry.json"
    shutil.copyfile(EngineRegistry().path, reg_path)
    reg = EngineRegistry(reg_path)
    for eid in engine_ids:
        reg.set_state(eid, EngineState.ACTIVE)
    return reg


def _make_finding(
    *,
    finding_id: str = "find-e2e-001",
    organization_id: str = "org-1",
    project_id: str = "proj-1",
    engine_id: str = "E06",
    tool_name: str = "bandit",
    rule_id: str = "B324",
    canonical_rule_id: str = "CWE-327",
    category: str = "crypto",
    file_path: str = "app/crypto.py",
    validation_state: FindingLifecycleState = FindingLifecycleState.VALIDATED,
) -> CanonicalFinding:
    digest = sha256_hex(f"{finding_id}:{rule_id}:{file_path}")
    return CanonicalFinding(
        finding_id=finding_id,
        organization_id=organization_id,
        project_id=project_id,
        scan_id="scan-wo13",
        asset_id="repo-wo13",
        category=category,
        title=f"{rule_id} in {file_path}",
        description="Verified security vulnerability",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_state=EvidenceState.FAIL,
        validation_state=validation_state,
        engine_id=tool_name,
        engine_version="1.8.0",
        rule_id=rule_id,
        canonical_rule_id=canonical_rule_id,
        location=FindingLocation(file_path=file_path, start_line=4, end_line=4),
        evidence_references=[
            EvidenceReference(
                evidence_id=f"ev-{finding_id}",
                storage_uri=f"memory://ev/{finding_id}",
                artifact_digest_sha256=digest,
                tier=EvidenceTier.E1_SOURCE_CODE,
                redacted_excerpt="vulnerable code excerpt",
            )
        ],
        provenance=FindingProvenance(
            engine_id=engine_id,
            tool_version=f"{tool_name}@1.8.0",
            repo_revision="abc1234",
            environment="isolated",
            scope="full",
            digest=digest,
            validation_method="verified_fixture",
        ),
        authorization=AuthorizationMetadata(organization_id=organization_id, project_id=project_id),
        fingerprint=digest,
    )


def _init_git_py_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "py_git_repo"
    repo.mkdir()
    (repo / "app").mkdir()
    (repo / "app" / "crypto.py").write_text(
        "import hashlib\n\ndef digest_token(val: str) -> str:\n    return hashlib.md5(val.encode()).hexdigest()\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_crypto.py").write_text(
        "from app.crypto import digest_token\n\ndef test_digest():\n    assert len(digest_token('abc')) > 0\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("fastapi==0.124.4\n", encoding="utf-8")

    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True, text=True)
    subprocess.run(["git", "config", "user.email", "ci@securescan.local"], cwd=repo, check=True, capture_output=True, text=True)
    subprocess.run(["git", "config", "user.name", "SecureScan CI"], cwd=repo, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True, text=True)
    subprocess.run(["git", "commit", "-m", "initial commit"], cwd=repo, check=True, capture_output=True, text=True)
    return repo


def test_end_to_end_verified_remediation_git_worktree_approval_and_fake_pr(tmp_path: Path) -> None:
    repo = _init_git_py_repo(tmp_path)
    original_content = (repo / "app" / "crypto.py").read_text(encoding="utf-8")
    reg = _active_registry(tmp_path, "E01", "E03", "E05", "E06")
    approval_store = ApprovalWorkflowStore(tmp_path / "approvals")
    fake_gh = RecordedFakeGitHubClient()

    # 1. Run pipeline with live writes disabled by default
    default_pipeline = VerifiedRemediationPipeline(
        approval_store=approval_store,
        pr_adapter=GitHubAppPrAdapter(client=fake_gh),
        engine_registry=reg,
        sandbox=DeterministicToolSandbox(),
    )
    finding = _make_finding()
    res = default_pipeline.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="assess-1",
        source_repo_dir=repo,
        delegator_principal=_human("human-lead"),
        repo_owner="acme",
        repo_name="payments-api",
    )

    # Source repo was NEVER modified and worktree was cleaned up
    assert (repo / "app" / "crypto.py").read_text(encoding="utf-8") == original_content
    assert res.patch_artifact is not None
    assert res.patch_artifact.worktree_mode == "git_worktree"
    assert not Path(res.patch_artifact.worktree_path).exists()
    assert "-    return hashlib.md5(val.encode()).hexdigest()" in res.patch_artifact.comparison.combined_unified_diff
    assert "+    return hashlib.sha256(val.encode()).hexdigest()" in res.patch_artifact.comparison.combined_unified_diff

    # Lifecycle transitions followed the enforced state machine
    assert [e.to_state for e in res.transition_events] == [
        FindingLifecycleState.PATCH_PROPOSED,
        FindingLifecycleState.RETESTING,
        FindingLifecycleState.VERIFIED_FIXED,
    ]
    assert res.final_state == FindingLifecycleState.VERIFIED_FIXED
    assert res.classification.verified_fixed is True
    assert res.verification_record is not None
    assert res.verification_record.lifecycle_result == FindingLifecycleState.VERIFIED_FIXED
    assert res.approval_request is not None
    assert res.approval_request.status == "PENDING_HUMAN_APPROVAL"

    # Anti-self-approval: proposing agent cannot approve
    with pytest.raises(ApprovalDecisionError):
        default_pipeline.approve_and_prepare_pr(
            res,
            approver_principal=_agent_principal("A22"),
            repo_owner="acme",
            repo_name="payments-api",
        )
    with pytest.raises(ApprovalDecisionError):
        default_pipeline.approve_and_prepare_pr(
            res,
            approver_principal=_human("A22"),
            repo_owner="acme",
            repo_name="payments-api",
        )

    # Human security engineer approves and prepares PR payload
    approved, payload = default_pipeline.approve_and_prepare_pr(
        res,
        approver_principal=_human("human-sec-reviewer"),
        repo_owner="acme",
        repo_name="payments-api",
    )
    assert approved.status == "APPROVED"
    assert approved.decided_by_user_id == "human-sec-reviewer"
    assert payload.draft is True

    # Default capability gate (live_github_writes=False) refuses PR publish
    with pytest.raises(LiveGitHubWriteDisabledError):
        default_pipeline.publish_approved_pr(res, approval=approved, payload=payload)
    assert fake_gh.recorded_calls == []

    # With explicit live_github_writes=True against RecordedFakeGitHubClient -> succeeds
    enabled_pr = GitHubAppPrAdapter(
        capabilities=RemediationCapabilities(live_github_writes=True),
        client=fake_gh,
    )
    pub = enabled_pr.publish_pull_request(payload, approval=approved, lifecycle_state=res.final_state)
    assert pub.status == "CREATED"
    assert pub.pr_number == 1
    assert pub.is_draft is True
    assert len(fake_gh.pull_requests) == 1


def test_anti_self_approval_rbac_and_policy_boundaries(tmp_path: Path) -> None:
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine)

    with SessionLocal() as db:
        owner = create_user(db, email="owner@acme.test", display_name="Owner")
        sec_eng = create_user(db, email="sec@acme.test", display_name="Sec Eng")
        dev = create_user(db, email="dev@acme.test", display_name="Dev")
        org, _ = bootstrap_organization_with_owner(
            db,
            creator_principal=_human(owner.id),
            name="Acme",
            slug="acme",
        )
        proj = create_tenant_project(
            db,
            actor_principal=_human(owner.id),
            organization_id=org.id,
            name="Core",
            slug="core",
        )
        add_organization_membership(db, organization_id=org.id, user_id=sec_eng.id, role_key=RoleKey.SECURITY_ENGINEER.value)
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=sec_eng.id, role_key=RoleKey.SECURITY_ENGINEER.value)
        add_organization_membership(db, organization_id=org.id, user_id=dev.id, role_key=RoleKey.DEVELOPER.value)
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=dev.id, role_key=RoleKey.DEVELOPER.value)
        db.commit()

        repo = _init_git_py_repo(tmp_path)
        reg = _active_registry(tmp_path, "E01", "E03", "E05", "E06")
        pipeline = VerifiedRemediationPipeline(
            approval_store=ApprovalWorkflowStore(tmp_path / "approvals_rbac"),
            engine_registry=reg,
            sandbox=DeterministicToolSandbox(),
        )
        finding = _make_finding(organization_id=org.id, project_id=proj.id)

        # Agent delegator rejected
        with pytest.raises(RemediationPolicyError):
            pipeline.run(
                finding,
                organization_id=org.id,
                project_id=proj.id,
                assessment_id="assess-rbac",
                source_repo_dir=repo,
                delegator_principal=_agent_principal("A22"),
            )

        # Same proposer and verifier rejected
        with pytest.raises(RemediationPolicyError):
            pipeline.run(
                finding,
                organization_id=org.id,
                project_id=proj.id,
                assessment_id="assess-rbac",
                source_repo_dir=repo,
                delegator_principal=_human(sec_eng.id),
                proposer_agent_id="A22",
                verifier_id="A22",
            )

        # Cross-tenant rejected
        with pytest.raises(RemediationPolicyError):
            pipeline.run(
                finding,
                organization_id="other-org",
                project_id=proj.id,
                assessment_id="assess-rbac",
                source_repo_dir=repo,
                delegator_principal=_human(sec_eng.id),
            )

        # Unvalidated finding rejected
        unvalidated = finding.model_copy(update={"validation_state": FindingLifecycleState.DISCOVERED})
        with pytest.raises(RemediationPolicyError):
            pipeline.run(
                unvalidated,
                organization_id=org.id,
                project_id=proj.id,
                assessment_id="assess-rbac",
                source_repo_dir=repo,
                delegator_principal=_human(sec_eng.id),
            )

        res = pipeline.run(
            finding,
            organization_id=org.id,
            project_id=proj.id,
            assessment_id="assess-rbac",
            source_repo_dir=repo,
            delegator_principal=_human(owner.id),
        )
        assert res.final_state == FindingLifecycleState.VERIFIED_FIXED

        # Developer lacks REMEDIATION_APPROVE RBAC permission
        with pytest.raises(ApprovalDecisionError, match="RBAC"):
            pipeline.approve_and_prepare_pr(
                res,
                approver_principal=_human(dev.id),
                repo_owner="acme",
                repo_name="core",
                db=db,
            )

        # Security engineer can approve
        approved, _ = pipeline.approve_and_prepare_pr(
            res,
            approver_principal=_human(sec_eng.id),
            repo_owner="acme",
            repo_name="core",
            db=db,
        )
        assert approved.status == "APPROVED"


def test_failed_and_unverifiable_patches_never_mark_verified_fixed(tmp_path: Path) -> None:
    repo = _init_git_py_repo(tmp_path)
    reg = _active_registry(tmp_path, "E01", "E03", "E05", "E06")

    # 1. Ineffective patch (changes comment only, hashlib.md5 remains) -> STILL_VULNERABLE
    pipeline_ok = VerifiedRemediationPipeline(
        approval_store=ApprovalWorkflowStore(tmp_path / "apr1"),
        engine_registry=reg,
        sandbox=DeterministicToolSandbox(),
    )
    finding = _make_finding()
    res_still_vuln = pipeline_ok.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a1",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
        patch_plan=PatchPlan(
            code_patches=[
                CodePatchSpec(
                    file_path="app/crypto.py",
                    old_snippet="def digest_token(val: str) -> str:",
                    new_snippet="# touched comment\ndef digest_token(val: str) -> str:",
                )
            ]
        ),
    )
    assert res_still_vuln.final_state == FindingLifecycleState.STILL_VULNERABLE
    assert res_still_vuln.classification.verified_fixed is False
    assert res_still_vuln.approval_request is None

    # 2. Patch introduces a NEW vulnerability (shell=True) -> STILL_VULNERABLE
    res_new_vuln = pipeline_ok.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a2",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
        patch_plan=PatchPlan(
            code_patches=[
                CodePatchSpec(
                    file_path="app/crypto.py",
                    full_content=(
                        "import hashlib, subprocess\n\n"
                        "def digest_token(val: str) -> str:\n"
                        "    subprocess.run('echo ' + val, shell=True)\n"
                        "    return hashlib.sha256(val.encode()).hexdigest()\n"
                    ),
                )
            ]
        ),
    )
    assert res_new_vuln.final_state == FindingLifecycleState.STILL_VULNERABLE
    assert res_new_vuln.classification.verified_fixed is False

    # 3. Tool crash / timeout during functional tests -> INCONCLUSIVE
    pipeline_crash = VerifiedRemediationPipeline(
        approval_store=ApprovalWorkflowStore(tmp_path / "apr2"),
        engine_registry=reg,
        sandbox=DeterministicToolSandbox(raise_on_pytest=TimeoutError("pytest timed out")),
    )
    res_timeout = pipeline_crash.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a3",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
    )
    assert res_timeout.final_state == FindingLifecycleState.INCONCLUSIVE
    assert res_timeout.classification.verified_fixed is False

    # 4. Unactivated EngineRegistry (default registry has E01/E03/E05/E06 non-active) -> INCONCLUSIVE
    pipeline_unavail = VerifiedRemediationPipeline(
        approval_store=ApprovalWorkflowStore(tmp_path / "apr3"),
        engine_registry=EngineRegistry(),
        sandbox=DeterministicToolSandbox(),
    )
    res_unavail = pipeline_unavail.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a4",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
    )
    assert res_unavail.final_state == FindingLifecycleState.INCONCLUSIVE
    assert res_unavail.classification.verified_fixed is False

    # 5. Compatibility regression (removes public function digest_token) -> INCONCLUSIVE
    res_compat = pipeline_ok.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a5",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
        patch_plan=PatchPlan(
            code_patches=[
                CodePatchSpec(
                    file_path="app/crypto.py",
                    full_content="import hashlib\n\ndef renamed_digest(val: str) -> str:\n    return hashlib.sha256(val.encode()).hexdigest()\n",
                )
            ]
        ),
    )
    assert res_compat.final_state == FindingLifecycleState.INCONCLUSIVE
    assert res_compat.regression_guardrails is not None
    assert res_compat.regression_guardrails.compat_state == EvidenceState.FAIL

    # 6. Privacy regression (raw secret embedded in patch) -> INCONCLUSIVE
    res_secret = pipeline_ok.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a6",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
        patch_plan=PatchPlan(
            code_patches=[
                CodePatchSpec(
                    file_path="app/crypto.py",
                    full_content=(
                        "import hashlib\n"
                        "KEY = 'AKIAIOSFODNN7EXAMPLE9999'\n"
                        "def digest_token(val: str) -> str:\n"
                        "    return hashlib.sha256(val.encode()).hexdigest()\n"
                    ),
                )
            ]
        ),
    )
    assert res_secret.final_state == FindingLifecycleState.INCONCLUSIVE
    assert res_secret.regression_guardrails is not None
    assert res_secret.regression_guardrails.privacy_state == EvidenceState.FAIL

    # 7. AI assertion only -> INCONCLUSIVE and PR blocked
    res_ai = pipeline_ok.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a7",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
        is_ai_assertion_only=True,
    )
    assert res_ai.final_state == FindingLifecycleState.INCONCLUSIVE
    with pytest.raises(PullRequestPreconditionError):
        pipeline_ok.approve_and_prepare_pr(
            res_ai,
            approver_principal=_human("human-sec"),
            repo_owner="acme",
            repo_name="repo",
        )

    # 8. Failed patch application (target snippet absent) -> INCONCLUSIVE
    res_bad_patch = pipeline_ok.run(
        finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="a8",
        source_repo_dir=repo,
        delegator_principal=_human("human-1"),
        patch_plan=PatchPlan(
            code_patches=[
                CodePatchSpec(
                    file_path="app/crypto.py",
                    old_snippet="DOES_NOT_EXIST",
                    new_snippet="replacement",
                )
            ]
        ),
    )
    assert res_bad_patch.final_state == FindingLifecycleState.INCONCLUSIVE
    assert res_bad_patch.errors


def test_dependency_update_and_config_hardening_pipeline(tmp_path: Path) -> None:
    # Dependency update verified via E11 OSV + E03 BuildDiagnostics + E05 pytest
    dep_repo = tmp_path / "dep_repo"
    dep_repo.mkdir()
    (dep_repo / "requirements.txt").write_text("urllib3==1.26.4\n", encoding="utf-8")
    (dep_repo / "tests").mkdir()
    (dep_repo / "tests" / "test_deps.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    reg = _active_registry(tmp_path, "E01", "E03", "E05", "E11", "E12")
    pipeline = VerifiedRemediationPipeline(
        approval_store=ApprovalWorkflowStore(tmp_path / "apr_dep"),
        engine_registry=reg,
        sandbox=DeterministicToolSandbox(),
    )
    dep_finding = _make_finding(
        finding_id="find-dep-001",
        engine_id="E11",
        tool_name="osv-scanner",
        rule_id="CVE-2023-43804",
        canonical_rule_id="CVE-2023-43804",
        category="dependency",
        file_path="requirements.txt",
    )
    dep_res = pipeline.run(
        dep_finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="assess-dep",
        source_repo_dir=dep_repo,
        delegator_principal=_human("human-1"),
        patch_plan=PatchPlan(
            dependency_updates=[
                DependencyUpdateSpec(
                    file_path="requirements.txt",
                    package_name="urllib3",
                    target_version="2.2.3",
                )
            ],
            rationale="Upgrade urllib3 to patched 2.2.3.",
        ),
    )
    assert dep_res.patch_artifact is not None
    assert "+urllib3==2.2.3" in dep_res.patch_artifact.comparison.combined_unified_diff
    # Without an osv-scanner CLI binary locally, E11 returns NOT_VERIFIED -> INCONCLUSIVE (never falsely Verified fixed)
    assert dep_res.security_retest is not None
    if dep_res.security_retest.security_state != EvidenceState.PASS or dep_res.security_retest.fallback_used:
        assert dep_res.final_state == FindingLifecycleState.INCONCLUSIVE
    else:
        assert dep_res.final_state == FindingLifecycleState.VERIFIED_FIXED

    # Config change verified via E12 IacConfigScanner (built-in non-fallback engine)
    cfg_repo = tmp_path / "cfg_repo"
    cfg_repo.mkdir()
    (cfg_repo / "Dockerfile").write_text("FROM python:3.12-slim\nUSER root\nCMD [\"python\"]\n", encoding="utf-8")
    (cfg_repo / "requirements.txt").write_text("fastapi==0.124.4\n", encoding="utf-8")
    (cfg_repo / "tests").mkdir()
    (cfg_repo / "tests" / "test_cfg.py").write_text("def test_cfg():\n    assert True\n", encoding="utf-8")

    cfg_finding = _make_finding(
        finding_id="find-cfg-001",
        engine_id="E12",
        tool_name="iac_config",
        rule_id="iac.dockerfile.root_user",
        canonical_rule_id="CWE-250",
        category="misconfig",
        file_path="Dockerfile",
    )
    cfg_res = pipeline.run(
        cfg_finding,
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="assess-cfg",
        source_repo_dir=cfg_repo,
        delegator_principal=_human("human-1"),
        patch_plan=PatchPlan(
            config_changes=[
                ConfigChangeSpec(
                    file_path="Dockerfile",
                    mode="text_replace",
                    old_text="USER root",
                    new_text="USER appuser",
                )
            ],
            rationale="Drop root user in Dockerfile.",
        ),
    )
    assert cfg_res.final_state == FindingLifecycleState.VERIFIED_FIXED
    assert cfg_res.approval_request is not None
