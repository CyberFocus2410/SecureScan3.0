"""Unit tests for Verified AI Remediation / Resolve (WO-13)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.core.security import assert_no_raw_secret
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
from app.remediation.github_pr import (
    GitHubAppConfig,
    GitHubAppPrAdapter,
    GitHubScopeViolationError,
    LiveGitHubWriteDisabledError,
    PullRequestPreconditionError,
    RecordedFakeGitHubClient,
    RemediationCapabilities,
    validate_fix_branch_name,
    validate_github_app_permissions,
)
from app.remediation.retest import (
    CodePatchSpec,
    ConfigChangeSpec,
    DependencyUpdateSpec,
    PatchApplicationError,
    RetestClassificationInput,
    apply_code_patch,
    apply_config_change,
    apply_dependency_update,
    classify_retest_outcome,
    compare_worktree_files,
    generate_regression_test,
    safe_resolve_worktree_path,
)
from app.swarm.orchestrator import ApprovalRequest

pytestmark = pytest.mark.remediation


def _make_validated_finding(
    *,
    finding_id: str = "finding-wo13-001",
    rule_id: str = "B324",
    canonical_rule_id: str = "CWE-327",
    category: str = "crypto",
    file_path: str = "app/crypto.py",
) -> CanonicalFinding:
    digest = sha256_hex(f"{finding_id}:{rule_id}")
    return CanonicalFinding(
        finding_id=finding_id,
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        asset_id="repo-1",
        category=category,
        title=f"Finding {rule_id}",
        description="Weak hash algorithm used",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_state=EvidenceState.FAIL,
        validation_state=FindingLifecycleState.VALIDATED,
        engine_id="bandit",
        engine_version="1.8.0",
        rule_id=rule_id,
        canonical_rule_id=canonical_rule_id,
        location=FindingLocation(file_path=file_path, start_line=4, end_line=4),
        evidence_references=[
            EvidenceReference(
                evidence_id="ev-initial-001",
                storage_uri="memory://evidence/ev-initial-001",
                artifact_digest_sha256=digest,
                tier=EvidenceTier.E1_SOURCE_CODE,
                redacted_excerpt="hashlib.md5(pw.encode())",
            )
        ],
        provenance=FindingProvenance(
            engine_id="E06",
            tool_version="bandit@1.8.0",
            repo_revision="abc1234",
            environment="isolated",
            scope="full",
            digest=digest,
            validation_method="bandit_ast",
        ),
        authorization=AuthorizationMetadata(organization_id="org-1", project_id="proj-1"),
        fingerprint=digest,
    )


def _approved_request(*, decided_by: str = "human-sec-eng") -> ApprovalRequest:
    return ApprovalRequest(
        approval_id="apr-unit-001",
        organization_id="org-1",
        project_id="proj-1",
        assessment_id="assess-1",
        finding_id="finding-wo13-001",
        patch_id="patch-001",
        worktree_ref="/tmp/wt-001",
        proposed_by_agent_id="A22",
        requested_by_actor_id="A22",
        status="APPROVED",
        decided_by_user_id=decided_by,
        decision_rationale="Reviewed diff and verification evidence.",
    )


def test_patch_comparison_redacts_secrets_and_computes_diff(tmp_path: Path) -> None:
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    aws_secret = "AKIAIOSFODNN7EXAMPLE9999"
    (before / "cfg.py").write_text("TOKEN = 'placeholder'\n", encoding="utf-8")
    (after / "cfg.py").write_text(f"TOKEN = '{aws_secret}'\n", encoding="utf-8")

    comp = compare_worktree_files(before, after, ["cfg.py"])
    assert comp.is_non_empty is True
    assert comp.files_changed == ["cfg.py"]
    assert comp.total_lines_added == 1
    assert comp.total_lines_removed == 1
    assert comp.secret_detected_in_diff is True
    assert_no_raw_secret(comp.combined_unified_diff, aws_secret)
    assert "[REDACTED:" in comp.combined_unified_diff


def test_dependency_updates_and_config_changes(tmp_path: Path) -> None:
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "requirements.txt").write_text("urllib3==1.26.4\nfastapi==0.111.0\n", encoding="utf-8")
    (wt / "package.json").write_text(
        json.dumps({"name": "web", "dependencies": {"lodash": "4.17.15"}}),
        encoding="utf-8",
    )
    (wt / "pyproject.toml").write_text('[project]\ndependencies = ["jinja2==2.11.2"]\n', encoding="utf-8")
    (wt / ".env.example").write_text("DEBUG=true\nPORT=8000\n", encoding="utf-8")
    (wt / "settings.json").write_text('{"debug": true, "strict": false}\n', encoding="utf-8")

    apply_dependency_update(
        wt,
        DependencyUpdateSpec(file_path="requirements.txt", package_name="urllib3", target_version="2.2.3"),
    )
    assert "urllib3==2.2.3" in (wt / "requirements.txt").read_text(encoding="utf-8")

    apply_dependency_update(
        wt,
        DependencyUpdateSpec(
            file_path="package.json",
            package_name="lodash",
            target_version="4.17.21",
            ecosystem="npm",
        ),
    )
    assert json.loads((wt / "package.json").read_text(encoding="utf-8"))["dependencies"]["lodash"] == "4.17.21"

    apply_dependency_update(
        wt,
        DependencyUpdateSpec(file_path="pyproject.toml", package_name="jinja2", target_version=">=3.1.4"),
    )
    assert "jinja2>=3.1.4" in (wt / "pyproject.toml").read_text(encoding="utf-8")

    apply_config_change(
        wt,
        ConfigChangeSpec(file_path=".env.example", mode="kv_set", updates={"DEBUG": "false"}),
    )
    assert "DEBUG=false" in (wt / ".env.example").read_text(encoding="utf-8")

    apply_config_change(
        wt,
        ConfigChangeSpec(file_path="settings.json", mode="json_merge", updates={"debug": False, "strict": True}),
    )
    assert json.loads((wt / "settings.json").read_text(encoding="utf-8")) == {"debug": False, "strict": True}

    with pytest.raises(ValueError, match="Unsafe or unpinned"):
        DependencyUpdateSpec(file_path="requirements.txt", package_name="urllib3", target_version="latest")


def test_worktree_path_safety_rejects_traversal_and_symlinks(tmp_path: Path) -> None:
    wt = tmp_path / "wt"
    wt.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("topsecret", encoding="utf-8")

    with pytest.raises(PatchApplicationError):
        safe_resolve_worktree_path(wt, "../secret.txt")
    with pytest.raises(PatchApplicationError):
        safe_resolve_worktree_path(wt, "/etc/passwd")
    with pytest.raises(PatchApplicationError):
        apply_code_patch(wt, CodePatchSpec(file_path="missing.py", old_snippet="a", new_snippet="b"))


def test_regression_test_generation_python_and_ts(tmp_path: Path) -> None:
    py_finding = _make_validated_finding()
    py_test = generate_regression_test(
        py_finding,
        patched_file_path="app/crypto.py",
        worktree_dir=tmp_path,
        write_to_worktree=True,
    )
    assert py_test.framework == "pytest"
    assert (tmp_path / py_test.test_file_path).is_file()
    assert "hashlib.md5" in py_test.source_code

    ts_finding = _make_validated_finding(
        finding_id="finding-ts-001",
        rule_id="custom.node.cmdi",
        canonical_rule_id="CWE-78",
        category="injection",
        file_path="src/exec.ts",
    )
    ts_test = generate_regression_test(ts_finding, patched_file_path="src/exec.ts")
    assert ts_test.framework == "vitest"
    assert "src/exec.ts" in ts_test.source_code


def test_retest_classification_accuracy_corpus(capsys) -> None:
    """Verify >= 95% retest classification accuracy across a 30-case controlled corpus."""
    def _sig(**overrides) -> RetestClassificationInput:
        base = dict(
            patch_applied=True,
            patch_non_empty=True,
            proposed_by_agent_id="A22",
            verifier_id="A23",
            is_ai_assertion_only=False,
            build_state=EvidenceState.PASS,
            typecheck_state=EvidenceState.PASS,
            functional_state=EvidenceState.PASS,
            security_state=EvidenceState.PASS,
            original_finding_still_present=False,
            new_security_findings_count=0,
            security_engine_fallback=False,
            regression_test_state=EvidenceState.PASS,
            perf_regression_state=EvidenceState.PASS,
            privacy_regression_state=EvidenceState.PASS,
            compat_regression_state=EvidenceState.PASS,
            retest_evidence_refs=["ev-1"],
        )
        base.update(overrides)
        return RetestClassificationInput(**base)

    corpus: list[tuple[str, RetestClassificationInput, FindingLifecycleState]] = [
        # True Verified Fixed cases
        ("all_green_py", _sig(), FindingLifecycleState.VERIFIED_FIXED),
        ("all_green_config_na_typecheck", _sig(typecheck_state=EvidenceState.NOT_APPLICABLE), FindingLifecycleState.VERIFIED_FIXED),
        ("all_green_na_perf_compat", _sig(perf_regression_state=EvidenceState.NOT_APPLICABLE, compat_regression_state=EvidenceState.NOT_APPLICABLE), FindingLifecycleState.VERIFIED_FIXED),
        ("all_green_multi_refs", _sig(retest_evidence_refs=["ev-e03", "ev-e06", "ev-e05"]), FindingLifecycleState.VERIFIED_FIXED),
        ("all_green_human_verifier", _sig(verifier_id="sec-eng-1"), FindingLifecycleState.VERIFIED_FIXED),
        # Still vulnerable cases
        ("vuln_still_present", _sig(security_state=EvidenceState.FAIL, original_finding_still_present=True), FindingLifecycleState.STILL_VULNERABLE),
        ("vuln_present_even_if_sec_state_pass_flag", _sig(original_finding_still_present=True), FindingLifecycleState.STILL_VULNERABLE),
        ("new_vuln_introduced", _sig(security_state=EvidenceState.FAIL, new_security_findings_count=1), FindingLifecycleState.STILL_VULNERABLE),
        ("new_vuln_count_only", _sig(new_security_findings_count=2), FindingLifecycleState.STILL_VULNERABLE),
        ("sec_fail_without_flag", _sig(security_state=EvidenceState.FAIL), FindingLifecycleState.STILL_VULNERABLE),
        ("vuln_present_and_build_fail", _sig(build_state=EvidenceState.FAIL, security_state=EvidenceState.FAIL, original_finding_still_present=True), FindingLifecycleState.STILL_VULNERABLE),
        # Inconclusive / unverifiable / failed build / regression cases (NEVER Verified fixed)
        ("patch_failed_to_apply", _sig(patch_applied=False), FindingLifecycleState.INCONCLUSIVE),
        ("empty_noop_patch", _sig(patch_non_empty=False), FindingLifecycleState.INCONCLUSIVE),
        ("ai_assertion_only", _sig(is_ai_assertion_only=True), FindingLifecycleState.INCONCLUSIVE),
        ("self_verification_same_actor", _sig(verifier_id="A22"), FindingLifecycleState.INCONCLUSIVE),
        ("sec_engine_error", _sig(security_state=EvidenceState.ERROR), FindingLifecycleState.INCONCLUSIVE),
        ("sec_engine_not_verified", _sig(security_state=EvidenceState.NOT_VERIFIED), FindingLifecycleState.INCONCLUSIVE),
        ("sec_engine_not_applicable", _sig(security_state=EvidenceState.NOT_APPLICABLE), FindingLifecycleState.INCONCLUSIVE),
        ("sec_engine_potential_gap", _sig(security_state=EvidenceState.POTENTIAL_GAP), FindingLifecycleState.INCONCLUSIVE),
        ("sec_engine_fallback", _sig(security_engine_fallback=True), FindingLifecycleState.INCONCLUSIVE),
        ("build_fail", _sig(build_state=EvidenceState.FAIL), FindingLifecycleState.INCONCLUSIVE),
        ("build_error", _sig(build_state=EvidenceState.ERROR), FindingLifecycleState.INCONCLUSIVE),
        ("build_not_verified", _sig(build_state=EvidenceState.NOT_VERIFIED), FindingLifecycleState.INCONCLUSIVE),
        ("typecheck_fail", _sig(typecheck_state=EvidenceState.FAIL), FindingLifecycleState.INCONCLUSIVE),
        ("typecheck_not_verified", _sig(typecheck_state=EvidenceState.NOT_VERIFIED), FindingLifecycleState.INCONCLUSIVE),
        ("functional_fail", _sig(functional_state=EvidenceState.FAIL), FindingLifecycleState.INCONCLUSIVE),
        ("functional_not_verified", _sig(functional_state=EvidenceState.NOT_VERIFIED), FindingLifecycleState.INCONCLUSIVE),
        ("regression_test_fail", _sig(regression_test_state=EvidenceState.FAIL), FindingLifecycleState.INCONCLUSIVE),
        ("privacy_regression_fail", _sig(privacy_regression_state=EvidenceState.FAIL), FindingLifecycleState.INCONCLUSIVE),
        ("compat_regression_fail", _sig(compat_regression_state=EvidenceState.FAIL), FindingLifecycleState.INCONCLUSIVE),
        ("perf_regression_fail", _sig(perf_regression_state=EvidenceState.FAIL), FindingLifecycleState.INCONCLUSIVE),
        ("missing_retest_evidence_refs", _sig(retest_evidence_refs=[]), FindingLifecycleState.INCONCLUSIVE),
    ]

    correct = 0
    mismatches: list[str] = []
    for case_id, signals, expected in corpus:
        result = classify_retest_outcome(signals)
        if expected != FindingLifecycleState.VERIFIED_FIXED:
            assert result.lifecycle_outcome != FindingLifecycleState.VERIFIED_FIXED
            assert result.verified_fixed is False
        if result.lifecycle_outcome == expected:
            correct += 1
        else:
            mismatches.append(f"{case_id}: expected={expected.value}, got={result.lifecycle_outcome.value}")

    total = len(corpus)
    accuracy = correct / total
    print(f"WO-13 Retest Classifier Accuracy: {correct}/{total} ({accuracy * 100:.2f}%)")
    assert not mismatches, f"Mismatches: {mismatches}"
    assert accuracy >= 0.95


def test_github_app_least_privilege_scopes_and_branch_guards() -> None:
    validate_github_app_permissions({"contents": "write", "pull_requests": "write"})
    assert validate_fix_branch_name("securescan/fix-finding-123") == "securescan/fix-finding-123"

    for bad_scope in (
        {"contents": "write", "pull_requests": "write", "administration": "write"},
        {"contents": "write", "pull_requests": "write", "workflows": "write"},
        {"contents": "write"},
        {"contents": "read", "pull_requests": "write"},
        {},
    ):
        with pytest.raises(GitHubScopeViolationError):
            validate_github_app_permissions(bad_scope)

    for bad_branch in ("main", "master", "develop", "release", "feature/foo", "securescan/fix-a/../b"):
        with pytest.raises(GitHubScopeViolationError):
            validate_fix_branch_name(bad_branch)


def test_github_pr_live_write_refusal_and_fake_flow() -> None:
    fake = RecordedFakeGitHubClient()
    approval = _approved_request()

    # Default capability flag has live_github_writes=False -> MUST refuse writes
    default_adapter = GitHubAppPrAdapter(client=fake)
    assert default_adapter.capabilities.live_github_writes is False

    payload = default_adapter.prepare_pull_request(
        organization_id="org-1",
        project_id="proj-1",
        finding_id="finding-wo13-001",
        patch_id="patch-001",
        lifecycle_state=FindingLifecycleState.VERIFIED_FIXED,
        approval=approval,
        repo_owner="acme",
        repo_name="api",
        title="fix(security): replace md5 with sha256",
        body="Verified remediation",
        commit_message="fix: replace md5",
        unified_diff="--- a/app/crypto.py\n+++ b/app/crypto.py\n-hashlib.md5\n+hashlib.sha256\n",
        patch_sha256=sha256_hex("diff"),
    )
    assert payload.draft is True
    assert payload.head_branch.startswith("securescan/fix-")

    with pytest.raises(LiveGitHubWriteDisabledError):
        default_adapter.publish_pull_request(
            payload,
            approval=approval,
            lifecycle_state=FindingLifecycleState.VERIFIED_FIXED,
        )
    assert fake.recorded_calls == []

    # Even with capability flag enabled, missing client (H1/H2 credentials) is refused
    enabled_no_client = GitHubAppPrAdapter(
        capabilities=RemediationCapabilities(live_github_writes=True),
        app_config=GitHubAppConfig(app_id="app-1", installation_id="inst-1"),
        client=None,
    )
    with pytest.raises(LiveGitHubWriteDisabledError):
        enabled_no_client.publish_pull_request(
            payload,
            approval=approval,
            lifecycle_state=FindingLifecycleState.VERIFIED_FIXED,
        )

    # With capability enabled + RecordedFakeGitHubClient -> succeeds deterministically
    enabled_fake_adapter = GitHubAppPrAdapter(
        capabilities=RemediationCapabilities(live_github_writes=True),
        client=fake,
    )
    res = enabled_fake_adapter.publish_pull_request(
        payload,
        approval=approval,
        lifecycle_state=FindingLifecycleState.VERIFIED_FIXED,
    )
    assert res.status == "CREATED"
    assert res.pr_number == 1
    assert res.pr_url == "https://github.com/acme/api/pull/1"
    assert res.is_draft is True
    assert [c["action"] for c in fake.recorded_calls] == [
        "create_branch",
        "commit_patch",
        "create_pull_request",
    ]


def test_github_pr_blocks_unverified_or_unapproved_or_self_approved() -> None:
    fake = RecordedFakeGitHubClient()
    adapter = GitHubAppPrAdapter(
        capabilities=RemediationCapabilities(live_github_writes=True),
        client=fake,
    )
    approval = _approved_request()

    # Non-Verified-fixed finding state is blocked
    for bad_state in (
        FindingLifecycleState.PATCH_PROPOSED,
        FindingLifecycleState.RETESTING,
        FindingLifecycleState.INCONCLUSIVE,
        FindingLifecycleState.STILL_VULNERABLE,
    ):
        with pytest.raises(PullRequestPreconditionError):
            adapter.prepare_pull_request(
                organization_id="org-1",
                project_id="proj-1",
                finding_id="finding-wo13-001",
                patch_id="patch-001",
                lifecycle_state=bad_state,
                approval=approval,
                repo_owner="acme",
                repo_name="api",
                title="fix",
                body="body",
                commit_message="fix",
                unified_diff="diff",
                patch_sha256=sha256_hex("diff"),
            )

    # Pending / agent-approved / cross-tenant approvals are blocked
    pending = approval.model_copy(update={"status": "PENDING_HUMAN_APPROVAL", "decided_by_user_id": None})
    agent_approved = approval.model_copy(update={"decided_by_user_id": "A22"})
    cross_tenant = approval.model_copy(update={"organization_id": "org-other"})
    for bad_apr in (None, pending, agent_approved, cross_tenant):
        with pytest.raises(PullRequestPreconditionError):
            adapter.prepare_pull_request(
                organization_id="org-1",
                project_id="proj-1",
                finding_id="finding-wo13-001",
                patch_id="patch-001",
                lifecycle_state=FindingLifecycleState.VERIFIED_FIXED,
                approval=bad_apr,
                repo_owner="acme",
                repo_name="api",
                title="fix",
                body="body",
                commit_message="fix",
                unified_diff="diff",
                patch_sha256=sha256_hex("diff"),
            )
