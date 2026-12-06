"""Unit tests for the Universal Evidence Engine (WO-04)."""
from __future__ import annotations

import json
import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.core.security import assert_no_raw_secret
from app.evidence.correlator import (
    check_provenance_coverage,
    compute_check_coverage,
    correlate_findings,
)
from app.evidence.normalizers import (
    canonicalize_rule_id,
    compute_finding_fingerprint,
    normalize_adapter_output,
)
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleMachine,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    IllegalLifecycleTransitionError,
    RemediationStatusRecord,
    RetentionMetadata,
    VerificationRecord,
    sha256_hex,
)
from app.evidence.store import (
    EvidenceTamperingError,
    LocalEncryptedFsEvidenceStore,
    S3MinioEvidenceBackend,
    TenantAccessDeniedError,
)

pytestmark = pytest.mark.evidence

ALL_NINE_ADAPTERS = (
    "semgrep",
    "bandit",
    "gitleaks",
    "trufflehog",
    "osv",
    "checkov",
    "custom",
    "dast",
    "dpdp",
)


def _sample_ref(eid: str = "ev-1") -> EvidenceReference:
    return EvidenceReference(
        evidence_id=eid,
        storage_uri=f"evidence://org-1/proj-1/{eid}",
        artifact_digest_sha256=sha256_hex(f"payload-{eid}"),
        tier=EvidenceTier.E1_SOURCE_CODE,
        redacted_excerpt="cursor.execute(...)",
    )


def _sample_finding(
    *,
    finding_id: str = "f-1",
    org_id: str = "org-1",
    proj_id: str = "proj-1",
    engine_id: str = "semgrep",
    rule_id: str = "python.sqlalchemy.sql-injection",
    canonical_rule_id: str = "CWE-89",
    file_path: str = "src/app.py",
    line: int = 12,
    evidence_state: EvidenceState = EvidenceState.FAIL,
    validation_state: FindingLifecycleState = FindingLifecycleState.DISCOVERED,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    title: str = "SQL Injection",
    evidence_refs: list[EvidenceReference] | None = None,
) -> CanonicalFinding:
    loc = FindingLocation(file_path=file_path, start_line=line, end_line=line)
    return CanonicalFinding(
        finding_id=finding_id,
        organization_id=org_id,
        project_id=proj_id,
        scan_id="scan-1",
        asset_id="repo-1",
        category="injection",
        title=title,
        description="Unsanitized SQL query",
        severity=severity,
        confidence=confidence,
        evidence_state=evidence_state,
        validation_state=validation_state,
        engine_id=engine_id,
        engine_version="1.102.0",
        rule_id=rule_id,
        canonical_rule_id=canonical_rule_id,
        location=loc,
        evidence_references=[_sample_ref(f"ev-{finding_id}")] if evidence_refs is None else evidence_refs,
        compliance_controls=["CWE-89", "OWASP-A03:2021"],
        provenance=FindingProvenance(
            engine_id=engine_id,
            tool_version="1.102.0",
            repo_revision="abc123def456",
            environment="isolated-ci",
            scope="full",
            digest=sha256_hex(finding_id),
            validation_method="sast_ast",
        ),
        authorization=AuthorizationMetadata(
            organization_id=org_id,
            project_id=proj_id,
        ),
        retention=RetentionMetadata(),
        fingerprint=compute_finding_fingerprint(canonical_rule_id, "repo-1", loc),
    )


def test_exact_seven_evidence_states():
    expected = {
        "Pass",
        "Fail",
        "Potential Gap",
        "Not Verified",
        "Not Applicable",
        "Error",
        "Upcoming",
    }
    assert {state.value for state in EvidenceState} == expected
    assert len(EvidenceState) == 7


@pytest.mark.parametrize("adapter", ALL_NINE_ADAPTERS)
def test_tool_error_never_yields_pass(adapter: str):
    ctx = {
        "organization_id": "org-1",
        "project_id": "proj-1",
        "scan_id": "scan-err",
        "asset_id": "asset-1",
        "repo_revision": "deadbeef",
    }
    # Crash / non-zero exit code
    res_crash = normalize_adapter_output(
        adapter,
        "{}",
        exit_code=2,
        status="FAILED",
        engine_version="1.0.0",
        error_message="segfault",
        **ctx,
    )
    assert res_crash.evidence_state == EvidenceState.ERROR
    assert res_crash.evidence_state != EvidenceState.PASS
    assert res_crash.findings == []

    # Timeout
    res_timeout = normalize_adapter_output(
        adapter,
        None,
        exit_code=124,
        status="TIMEOUT",
        engine_version="1.0.0",
        error_message="timed out",
        **ctx,
    )
    assert res_timeout.evidence_state == EvidenceState.ERROR
    assert res_timeout.evidence_state != EvidenceState.PASS

    # Malformed JSON output
    res_malformed = normalize_adapter_output(
        adapter,
        "{not-valid-json",
        exit_code=0,
        status="COMPLETED",
        engine_version="1.0.0",
        **ctx,
    )
    assert res_malformed.evidence_state == EvidenceState.ERROR
    assert res_malformed.evidence_state != EvidenceState.PASS


@pytest.mark.parametrize("adapter", ALL_NINE_ADAPTERS)
def test_missing_engine_never_yields_pass(adapter: str):
    ctx = {
        "organization_id": "org-1",
        "project_id": "proj-1",
        "scan_id": "scan-unavail",
        "asset_id": "asset-1",
        "repo_revision": "deadbeef",
    }
    res_missing = normalize_adapter_output(
        adapter,
        None,
        engine_available=False,
        engine_version="unknown",
        **ctx,
    )
    assert res_missing.evidence_state == EvidenceState.NOT_VERIFIED
    assert res_missing.evidence_state != EvidenceState.PASS
    assert res_missing.findings == []

    # Fallback with zero findings must not fabricate Pass
    res_fallback = normalize_adapter_output(
        adapter,
        [] if adapter in ("gitleaks", "trufflehog", "custom") else (
            {"results": []} if adapter in ("semgrep", "bandit", "osv") else (
                {"results": {"failed_checks": []}} if adapter == "checkov" else (
                    {"findings": []} if adapter == "dast" else {"controls": []}
                )
            )
        ),
        fallback=True,
        engine_version="1.0.0",
        **ctx,
    )
    assert res_fallback.evidence_state == EvidenceState.NOT_VERIFIED
    assert res_fallback.evidence_state != EvidenceState.PASS


def test_dpdp_upcoming_and_not_applicable_states():
    res = normalize_adapter_output(
        "dpdp",
        {
            "controls": [
                {
                    "control_id": "DPDP-006",
                    "title": "Reasonable security safeguards",
                    "act_section": "Section 8(5)",
                    "state": "NOT_VERIFIED",
                    "effective_date_status": "UPCOMING",
                    "rationale": "Commencement scheduled 2027-05-13",
                }
            ]
        },
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-dpdp",
        asset_id="asset-1",
        engine_version="1.0.0",
    )
    assert res.evidence_state == EvidenceState.UPCOMING
    assert len(res.findings) == 1
    assert res.findings[0].evidence_state == EvidenceState.UPCOMING

    res_na = normalize_adapter_output(
        "bandit",
        None,
        applicable=False,
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-na",
        asset_id="asset-1",
        engine_version="1.8.0",
    )
    assert res_na.evidence_state == EvidenceState.NOT_APPLICABLE


def test_lifecycle_state_machine_legal_and_illegal_transitions():
    finding = _sample_finding()
    assert finding.validation_state == FindingLifecycleState.DISCOVERED

    # Illegal jumps from Discovered
    for illegal in (
        FindingLifecycleState.CORROBORATED,
        FindingLifecycleState.VALIDATED,
        FindingLifecycleState.PATCH_PROPOSED,
        FindingLifecycleState.RETESTING,
        FindingLifecycleState.VERIFIED_FIXED,
    ):
        with pytest.raises(IllegalLifecycleTransitionError):
            FindingLifecycleMachine.transition(finding, illegal, actor_id="sec-eng-1")

    # Legal forward path
    f1, ev1 = FindingLifecycleMachine.transition(
        finding, FindingLifecycleState.INVESTIGATING, actor_id="sec-eng-1", reason="Triaging"
    )
    assert ev1.from_state == FindingLifecycleState.DISCOVERED
    assert f1.validation_state == FindingLifecycleState.INVESTIGATING

    f2, _ = FindingLifecycleMachine.transition(
        f1, FindingLifecycleState.CORROBORATED, actor_id="sec-eng-1"
    )
    # Validated requires non-empty evidence references
    f2_no_refs = f2.model_copy(update={"evidence_references": []})
    with pytest.raises(IllegalLifecycleTransitionError, match="evidence_references"):
        FindingLifecycleMachine.transition(
            f2_no_refs, FindingLifecycleState.VALIDATED, actor_id="sec-eng-1"
        )

    f3, _ = FindingLifecycleMachine.transition(
        f2, FindingLifecycleState.VALIDATED, actor_id="sec-eng-1"
    )
    f4, _ = FindingLifecycleMachine.transition(
        f3,
        FindingLifecycleState.PATCH_PROPOSED,
        actor_id="agent-resolve",
        patch_ref="pr#42",
    )
    f5, _ = FindingLifecycleMachine.transition(
        f4, FindingLifecycleState.RETESTING, actor_id="runner-1"
    )

    # Cannot mark Verified fixed without new retest evidence
    with pytest.raises(IllegalLifecycleTransitionError, match="new retest evidence"):
        FindingLifecycleMachine.transition(
            f5, FindingLifecycleState.VERIFIED_FIXED, actor_id="sec-eng-1"
        )

    # Agent cannot self-approve its own proposed remediation
    with pytest.raises(IllegalLifecycleTransitionError, match="self-approve"):
        FindingLifecycleMachine.transition(
            f5,
            FindingLifecycleState.VERIFIED_FIXED,
            actor_id="agent-resolve",
            is_agent=True,
            new_evidence_references=[_sample_ref("ev-retest-1")],
        )

    # Still vulnerable -> Patch proposed -> Retesting -> Inconclusive -> Retesting -> Verified fixed
    f6_vuln, _ = FindingLifecycleMachine.transition(
        f5,
        FindingLifecycleState.STILL_VULNERABLE,
        actor_id="sec-eng-2",
        new_evidence_references=[_sample_ref("ev-retest-fail")],
    )
    assert f6_vuln.severity == Severity.HIGH  # preserved independently
    assert f6_vuln.confidence == Confidence.HIGH

    f7_patch, _ = FindingLifecycleMachine.transition(
        f6_vuln, FindingLifecycleState.PATCH_PROPOSED, actor_id="dev-1", patch_ref="pr#43"
    )
    f8_retest, _ = FindingLifecycleMachine.transition(
        f7_patch, FindingLifecycleState.RETESTING, actor_id="runner-2"
    )
    f9_inc, _ = FindingLifecycleMachine.transition(
        f8_retest, FindingLifecycleState.INCONCLUSIVE, actor_id="runner-2"
    )
    f10_retest, _ = FindingLifecycleMachine.transition(
        f9_inc, FindingLifecycleState.RETESTING, actor_id="runner-3"
    )
    f11_fixed, _ = FindingLifecycleMachine.transition(
        f10_retest,
        FindingLifecycleState.VERIFIED_FIXED,
        actor_id="sec-eng-2",
        new_evidence_references=[_sample_ref("ev-retest-pass")],
    )
    assert f11_fixed.validation_state == FindingLifecycleState.VERIFIED_FIXED
    assert f11_fixed.severity == Severity.HIGH  # original severity preserved

    # Terminal Verified fixed rejects further transitions
    with pytest.raises(IllegalLifecycleTransitionError):
        FindingLifecycleMachine.transition(
            f11_fixed, FindingLifecycleState.INVESTIGATING, actor_id="sec-eng-2"
        )


def test_ai_assertion_cannot_verify_fixed():
    with pytest.raises(ValidationError, match="No AI assertion"):
        VerificationRecord(
            finding_id="f-1",
            organization_id="org-1",
            project_id="proj-1",
            scan_id="scan-1",
            repo_revision="abc123",
            outcome=EvidenceState.PASS,
            lifecycle_result=FindingLifecycleState.VERIFIED_FIXED,
            verifier_id="agent-a24",
            is_ai_assertion=True,
            evidence_references=[_sample_ref("ev-1")],
        )


@pytest.mark.parametrize("algorithm", ["AES-256-GCM", "FERNET"])
def test_evidence_store_encryption_and_tamper_detection(tmp_path: Path, algorithm: str):
    store = LocalEncryptedFsEvidenceStore(tmp_path / f"store-{algorithm}", algorithm=algorithm)
    rec = store.put_blob(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        finding_id="f-1",
        payload={"snippet": "cursor.execute(q)", "line": 42},
    )
    assert store.verify_chain().valid is True
    loaded = store.get_blob(rec.evidence_id, organization_id="org-1", project_id="proj-1")
    assert loaded == {"snippet": "cursor.execute(q)", "line": 42}

    # Tamper with encrypted blob bytes on disk
    blob_path = tmp_path / f"store-{algorithm}" / "blobs" / rec.blob_key
    raw_bytes = bytearray(blob_path.read_bytes())
    raw_bytes[-1] ^= 0xFF
    blob_path.write_bytes(bytes(raw_bytes))

    with pytest.raises(EvidenceTamperingError):
        store.get_blob(rec.evidence_id, organization_id="org-1", project_id="proj-1")

    verify_res = store.verify_chain()
    assert verify_res.valid is False
    assert any("Blob integrity failure" in v for v in verify_res.violations)


def test_evidence_store_chain_entry_tamper_detected(tmp_path: Path):
    store = LocalEncryptedFsEvidenceStore(tmp_path / "chain-tamper")
    rec1 = store.put_blob(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        payload={"item": 1},
    )
    store.put_blob(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        payload={"item": 2},
    )
    assert store.verify_chain().valid is True

    # Tamper with first entry's blob_digest_sha256 in chain.jsonl
    chain_file = tmp_path / "chain-tamper" / "chain.jsonl"
    lines = chain_file.read_text(encoding="utf-8").splitlines()
    entry0 = json.loads(lines[0])
    entry0["blob_digest_sha256"] = "f" * 64
    lines[0] = json.dumps(entry0)
    chain_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = store.verify_chain()
    assert res.valid is False
    assert any("Chain entry hash tampered" in v for v in res.violations)
    assert rec1.evidence_id


def test_retention_legal_hold_and_purge_preserves_chain(tmp_path: Path):
    store = LocalEncryptedFsEvidenceStore(tmp_path / "retention-store")
    past = datetime.now(timezone.utc) - timedelta(days=2)

    held = store.put_blob(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        payload={"keep": True},
        retention=RetentionMetadata(retention_class="legal_hold", retain_until=past, legal_hold=True),
    )
    expired = store.put_blob(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        payload={"expire": True},
        retention=RetentionMetadata(retention_class="ephemeral_30d", retain_until=past, legal_hold=False),
    )

    purged = store.purge_expired(organization_id="org-1", project_id="proj-1")
    assert purged == [expired.evidence_id]
    assert held.evidence_id in store.list_evidence_ids(organization_id="org-1", project_id="proj-1")
    assert store.get_blob(held.evidence_id, organization_id="org-1", project_id="proj-1") == {"keep": True}
    with pytest.raises(FileNotFoundError):
        store.get_blob(expired.evidence_id, organization_id="org-1", project_id="proj-1")
    assert store.verify_chain().valid is True


def test_s3_minio_backend_contract():
    with pytest.raises(ValueError, match="https://"):
        S3MinioEvidenceBackend(bucket="securescan-evidence", endpoint_url="http://minio.remote.example:9000")

    fake_objects: dict[tuple[str, str], dict] = {}

    class FakeS3Client:
        def put_object(self, **kwargs):
            fake_objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs

        def get_object(self, **kwargs):
            return {"Body": fake_objects[(kwargs["Bucket"], kwargs["Key"])]["Body"]}

        def head_object(self, **kwargs):
            if (kwargs["Bucket"], kwargs["Key"]) not in fake_objects:
                raise KeyError("404")

        def delete_object(self, **kwargs):
            fake_objects.pop((kwargs["Bucket"], kwargs["Key"]), None)

    backend = S3MinioEvidenceBackend(
        bucket="securescan-evidence",
        endpoint_url="https://minio.internal:9000",
        client=FakeS3Client(),
    )
    uri = backend.put_object("orgs/o1/projects/p1/evidence/e1.enc", b"ciphertext")
    assert uri == "s3://securescan-evidence/evidence/orgs/o1/projects/p1/evidence/e1.enc"
    assert backend.exists("orgs/o1/projects/p1/evidence/e1.enc") is True
    assert backend.get_object("orgs/o1/projects/p1/evidence/e1.enc") == b"ciphertext"
    assert fake_objects[("securescan-evidence", "evidence/orgs/o1/projects/p1/evidence/e1.enc")]["ServerSideEncryption"] == "AES256"


def test_property_synthetic_secrets_redacted_everywhere(tmp_path: Path, caplog):
    """Property-style test generating randomized synthetic secrets across formats & sinks."""
    rng = random.Random(20261206)

    def rand_alnum(n: int) -> str:
        return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))

    def rand_upper_alnum(n: int) -> str:
        return "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(n))

    synthetic_secrets = []
    for _ in range(15):
        synthetic_secrets.extend(
            [
                f"AKIA{rand_upper_alnum(16)}",
                f"ghp_{rand_alnum(38)}",
                f"glpat-{rand_alnum(24)}",
                f"xoxb-{rng.randint(10000000000, 99999999999)}-{rng.randint(10000000000, 99999999999)}-{rand_alnum(12)}",
                f"sk_live_{rand_alnum(24)}",
                f"eyJ{rand_alnum(16)}.eyJ{rand_alnum(16)}.{rand_alnum(16)}",
                f"pw_{rand_alnum(16)}",
            ]
        )

    store = LocalEncryptedFsEvidenceStore(tmp_path / "secret-prop-store")
    caplog.set_level("INFO")

    for idx, secret in enumerate(synthetic_secrets):
        if secret.startswith("pw_"):
            snippet = f'db_password = "{secret}"'
            raw_line = f"password='{secret}'"
        else:
            snippet = f"Authorization: Bearer {secret}" if secret.startswith("eyJ") else f"token = '{secret}'"
            raw_line = snippet

        res = normalize_adapter_output(
            "gitleaks",
            [
                {
                    "RuleID": "generic-api-key",
                    "Description": f"Leaked credential {raw_line}",
                    "File": f"src/config_{idx}.py",
                    "StartLine": idx + 1,
                    "EndLine": idx + 1,
                    "Match": snippet,
                }
            ],
            organization_id="org-sec",
            project_id="proj-sec",
            scan_id=f"scan-{idx}",
            asset_id="repo-sec",
            engine_version="8.21.2",
        )
        assert len(res.findings) == 1
        finding = res.findings[0]
        rec = store.put_blob(
            organization_id="org-sec",
            project_id="proj-sec",
            scan_id=f"scan-{idx}",
            finding_id=finding.finding_id,
            payload={"finding": finding.model_dump(mode="json"), "raw_snippet": snippet},
        )
        loaded = store.get_blob(rec.evidence_id, organization_id="org-sec", project_id="proj-sec")

        # Raw secret must NEVER appear in finding, observation, store payload, or metadata
        assert_no_raw_secret(finding.model_dump(mode="json"), secret)
        assert_no_raw_secret(res.observations[0].model_dump(mode="json"), secret)
        assert_no_raw_secret(loaded, secret)
        assert_no_raw_secret(rec.model_dump(mode="json"), secret)
        assert "[REDACTED:" in loaded["raw_snippet"]

    # Inspect every file written under store root (blobs, metadata, chain.jsonl)
    for file_path in (tmp_path / "secret-prop-store").rglob("*"):
        if file_path.is_file():
            content = file_path.read_bytes()
            for secret in synthetic_secrets:
                assert_no_raw_secret(content, secret)
    for secret in synthetic_secrets:
        assert_no_raw_secret(caplog.text, secret)


def test_correlator_preserves_contradictions_and_never_merges_by_title():
    # Two findings at same canonical rule + asset + location with contradictory states (Fail vs Pass)
    f_fail = _sample_finding(
        finding_id="f-fail",
        engine_id="semgrep",
        rule_id="python.sqlalchemy.sql-injection",
        canonical_rule_id="CWE-89",
        file_path="./src/app.py",
        line=12,
        evidence_state=EvidenceState.FAIL,
        title="Generic Issue Title",
    )
    f_pass = _sample_finding(
        finding_id="f-pass",
        engine_id="custom",
        rule_id="CWE-89",
        canonical_rule_id="CWE-89",
        file_path="src/app.py",
        line=12,
        evidence_state=EvidenceState.PASS,
        title="Generic Issue Title",
    )
    # Unrelated issue sharing the exact same title but different rule & line -> must NOT merge
    f_unrelated = _sample_finding(
        finding_id="f-other",
        engine_id="bandit",
        rule_id="B602",
        canonical_rule_id="CWE-78",
        file_path="src/app.py",
        line=99,
        evidence_state=EvidenceState.FAIL,
        title="Generic Issue Title",
    )

    corr = correlate_findings([f_pass, f_fail, f_unrelated])
    assert corr.deduplicated_count == 2
    assert corr.contradictions_detected == 1

    sqli = next(f for f in corr.findings if f.canonical_rule_id == "CWE-89")
    assert sqli.evidence_state == EvidenceState.FAIL  # conservative Fail preserved over Pass
    assert sqli.verification_status.status == "contradicted"
    assert len(sqli.contradictory_evidence) == 1
    assert sqli.contradictory_evidence[0].reported_state == EvidenceState.PASS
    assert sqli.contradictory_evidence[0].engine_id == "custom"
    assert "f-pass" in sqli.related_findings


def test_provenance_coverage_and_check_coverage():
    valid = _sample_finding(finding_id="f-valid")
    incomplete = _sample_finding(finding_id="f-inc")
    incomplete = incomplete.model_copy(
        update={
            "provenance": incomplete.provenance.model_copy(update={"tool_version": "unknown"})
        }
    )

    report_ok = check_provenance_coverage([valid])
    assert report_ok.coverage_ratio == 1.0
    assert report_ok.incomplete_findings == 0

    report_gap = check_provenance_coverage([valid, incomplete])
    assert report_gap.coverage_ratio == 0.5
    assert "tool_version" in report_gap.missing_by_finding["f-inc"]

    # Check coverage keeps Error and Not Verified in denominator
    res_err = normalize_adapter_output(
        "semgrep", "bad", exit_code=2, status="FAILED",
        organization_id="o", project_id="p", scan_id="s", asset_id="a",
    )
    res_unavail = normalize_adapter_output(
        "bandit", None, engine_available=False,
        organization_id="o", project_id="p", scan_id="s", asset_id="a",
    )
    res_pass = normalize_adapter_output(
        "gitleaks", [], status="COMPLETED", engine_version="8.21.2",
        organization_id="o", project_id="p", scan_id="s", asset_id="a",
    )
    cov = compute_check_coverage([res_err, res_unavail, res_pass])
    assert cov.total_applicable_checks == 3
    assert cov.assessed_applicable_checks == 1
    assert cov.error_checks == 1
    assert cov.not_verified_checks == 1
    assert canonicalize_rule_id("B608") == "CWE-89"
    assert canonicalize_rule_id("python.sqlalchemy.security.sql-injection") == "CWE-89"


def test_cross_tenant_store_isolation(tmp_path: Path):
    store = LocalEncryptedFsEvidenceStore(tmp_path / "tenant-store")
    rec_a = store.put_blob(
        organization_id="org-a",
        project_id="proj-a",
        scan_id="scan-a",
        payload={"secret": "none"},
    )
    with pytest.raises(TenantAccessDeniedError):
        store.get_blob(rec_a.evidence_id, organization_id="org-b", project_id="proj-b")
    with pytest.raises(TenantAccessDeniedError):
        store.get_blob(rec_a.evidence_id, organization_id="org-a", project_id="proj-other")
    with pytest.raises(TenantAccessDeniedError):
        store.export_evidence(rec_a.evidence_id, organization_id="org-b", project_id="proj-b")
    assert store.list_evidence_ids(organization_id="org-b", project_id="proj-b") == []
