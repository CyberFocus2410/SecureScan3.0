"""Integration tests for WO-15 Gateway exports, RBAC authorization, redaction, and CLI."""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.membership_service import bootstrap_organization_with_owner
from app.authorization.permissions import PrincipalType
from app.core.db import Base
from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.core.security import assert_no_raw_secret
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    EvidenceReference,
    EvidenceState,
    FindingLocation,
    FindingProvenance,
    sha256_hex,
)
from app.gateway.cli import (
    EXIT_BLOCKED,
    EXIT_CONDITIONAL_STRICT,
    EXIT_INSUFFICIENT_EVIDENCE,
    EXIT_READY,
    EXIT_UNAUTHORIZED,
    securescan_ci,
)
from app.gateway.decisions import (
    CrossTenantEvidenceError,
    EngineAssessmentInput,
    ReleaseDecision,
    ReleaseGateEvaluator,
)
from app.gateway.exports import (
    ExportFormat,
    SbomComponentInput,
    export_release_artifact,
    render_release_export,
)
from app.gateway.policy_as_code import ReleasePolicyPack
from app.models.platform import AuthorizationAuditEventModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_project,
    create_user,
)

pytestmark = pytest.mark.release_gates

_NOW = datetime(2026, 12, 7, 14, 0, 0, tzinfo=timezone.utc)
_REPO_ROOT = Path(__file__).resolve().parents[3]
_BACKEND_DIR = _REPO_ROOT / "backend"

_CANARY_AWS = "AKIA1234567890ABCDEF"
_CANARY_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
_CANARY_PASS = "Sup3rS3cretDBPass!"


def _make_db(tmp_path: Path):
    db_path = tmp_path / "gateway_rbac.db"
    db_url = "sqlite:///" + db_path.as_posix()
    engine = create_engine(db_url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return db_url, engine, Session


def _build_findings_with_secrets(org_id: str, project_id: str, scan_id: str) -> list[CanonicalFinding]:
    prov = FindingProvenance(
        engine_id="E10",
        tool_version="8.30.1",
        repo_revision="b" * 40,
        environment="isolated-docker",
        scope="full",
        digest=sha256_hex("e10-prov"),
        validation_method="automated_adapter",
    )
    fid1 = str(uuid4())
    fid2 = str(uuid4())
    return [
        CanonicalFinding(
            finding_id=fid1,
            organization_id=org_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id="repo-api",
            category="secrets",
            title=f"Hardcoded AWS key {_CANARY_AWS} in settings",
            description=f"Found token {_CANARY_GH} and password={_CANARY_PASS} in config.",
            severity=Severity.CRITICAL,
            confidence=Confidence.CONFIRMED,
            evidence_state=EvidenceState.FAIL,
            engine_id="E10",
            engine_version="8.30.1",
            rule_id="gitleaks-aws-access-key",
            canonical_rule_id="SECRET-AWS-ACCESS-KEY",
            location=FindingLocation(file_path="app/config.py", start_line=14, end_line=14),
            evidence_references=[
                EvidenceReference(
                    evidence_id=f"ev-{fid1[:8]}",
                    storage_uri=f"local://evidence/{fid1}.json",
                    artifact_digest_sha256=sha256_hex(fid1),
                    tier=EvidenceTier.E1_SOURCE_CODE,
                    redacted_excerpt=f"AWS_KEY={_CANARY_AWS}",
                )
            ],
            provenance=prov,
            authorization=AuthorizationMetadata(organization_id=org_id, project_id=project_id),
            fingerprint=sha256_hex(f"{fid1}:aws"),
        ),
        CanonicalFinding(
            finding_id=fid2,
            organization_id=org_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id="repo-api",
            category="dependencies",
            title="Vulnerable requests package CVE-2024-9999",
            description="Upgrade requests beyond 2.31.0.",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            evidence_state=EvidenceState.FAIL,
            engine_id="E11",
            engine_version="1.9.0",
            rule_id="CVE-2024-9999",
            canonical_rule_id="CVE-2024-9999",
            location=FindingLocation(file_path="requirements.txt", start_line=4, end_line=4),
            provenance=prov.model_copy(update={"engine_id": "E11"}),
            authorization=AuthorizationMetadata(organization_id=org_id, project_id=project_id),
            fingerprint=sha256_hex(f"{fid2}:cve"),
        ),
    ]


def _passing_engines() -> list[EngineAssessmentInput]:
    return [
        EngineAssessmentInput(
            engine_id="E03", tool_name="build", evidence_state=EvidenceState.PASS, build_passed=True
        ),
        EngineAssessmentInput(
            engine_id="E05", tool_name="pytest", evidence_state=EvidenceState.PASS, tests_passed=True
        ),
        EngineAssessmentInput(engine_id="E06", tool_name="semgrep", evidence_state=EvidenceState.PASS),
        EngineAssessmentInput(engine_id="E10", tool_name="gitleaks", evidence_state=EvidenceState.PASS),
        EngineAssessmentInput(engine_id="E11", tool_name="osv", evidence_state=EvidenceState.PASS),
    ]


def _components() -> list[SbomComponentInput]:
    return [
        SbomComponentInput(
            name="fastapi", version="0.124.4", ecosystem="pypi", license="MIT", scope="required"
        ),
        SbomComponentInput(
            name="requests",
            version=f"2.31.0-{_CANARY_AWS}",
            ecosystem="pypi",
            license="Apache-2.0",
            scope="required",
        ),
    ]


def test_exports_all_formats_deterministic_redacted_and_schema_valid(tmp_path: Path):
    """All 5 export formats are deterministic, schema-valid, secret-redacted, and RBAC-authorized."""
    _, db_engine, Session = _make_db(tmp_path)
    try:
        with Session() as db:
            owner = create_user(db, display_name="Owner A")
            sec_eng = create_user(db, display_name="Sec Eng A")
            viewer = create_user(db, display_name="Viewer A")
            outsider = create_user(db, display_name="Outsider B")
            db.commit()

            org_a, _ = bootstrap_organization_with_owner(
                db,
                creator_principal=AuthenticatedPrincipal(user_id=owner.id),
                name="Org A",
                slug="org-a",
            )
            org_b, _ = bootstrap_organization_with_owner(
                db,
                creator_principal=AuthenticatedPrincipal(user_id=outsider.id),
                name="Org B",
                slug="org-b",
            )
            proj_a = create_project(db, organization_id=org_a.id, name="Proj A", slug="proj-a")
            proj_b = create_project(db, organization_id=org_b.id, name="Proj B", slug="proj-b")
            add_organization_membership(
                db, organization_id=org_a.id, user_id=sec_eng.id, role_key="viewer"
            )
            add_project_membership(
                db,
                organization_id=org_a.id,
                project_id=proj_a.id,
                user_id=sec_eng.id,
                role_key="security_engineer",
            )
            add_organization_membership(
                db, organization_id=org_a.id, user_id=viewer.id, role_key="viewer"
            )
            add_project_membership(
                db,
                organization_id=org_a.id,
                project_id=proj_a.id,
                user_id=viewer.id,
                role_key="viewer",
            )
            db.commit()

            findings = _build_findings_with_secrets(org_a.id, proj_a.id, "scan-exp-1")
            gate_result = ReleaseGateEvaluator.evaluate(
                organization_id=org_a.id,
                project_id=proj_a.id,
                scan_id="scan-exp-1",
                repo_revision="b" * 40,
                findings=findings,
                engine_results=_passing_engines(),
                as_of_time=_NOW,
            )
            assert gate_result.decision == ReleaseDecision.BLOCKED

            sec_principal = AuthenticatedPrincipal(user_id=sec_eng.id)
            viewer_principal = AuthenticatedPrincipal(user_id=viewer.id)
            outsider_principal = AuthenticatedPrincipal(user_id=outsider.id)
            agent_principal = AuthenticatedPrincipal(
                user_id="agent-a24",
                principal_type=PrincipalType.AGENT_PRINCIPAL,
            )

            # RBAC denials: viewer (no EVIDENCE_EXPORT), outsider (cross-tenant), agent, anonymous
            for denied_principal in (viewer_principal, outsider_principal, agent_principal, None):
                with pytest.raises(AuthorizationDeniedError):
                    export_release_artifact(
                        db=db,
                        principal=denied_principal,
                        export_format=ExportFormat.SARIF,
                        gate_result=gate_result,
                        findings=findings,
                    )

            # Cross-tenant finding injection blocked even for authorized principal
            foreign_finding = _build_findings_with_secrets(org_b.id, proj_b.id, "scan-exp-1")[0]
            with pytest.raises(CrossTenantEvidenceError):
                export_release_artifact(
                    db=db,
                    principal=sec_principal,
                    export_format=ExportFormat.JSON,
                    gate_result=gate_result,
                    findings=[foreign_finding],
                )

            # Authorized export across all 5 formats + determinism + canary secret redaction
            for fmt in ExportFormat:
                art1 = export_release_artifact(
                    db=db,
                    principal=sec_principal,
                    export_format=fmt,
                    gate_result=gate_result,
                    findings=findings,
                    components=_components(),
                    project_name="SecureScan Demo",
                )
                art2 = export_release_artifact(
                    db=db,
                    principal=sec_principal,
                    export_format=fmt,
                    gate_result=gate_result,
                    findings=findings,
                    components=_components(),
                    project_name="SecureScan Demo",
                )
                assert art1.content_bytes == art2.content_bytes
                assert art1.sha256 == art2.sha256
                assert len(art1.sha256) == 64

                # Verify zero raw secrets leak into any export format
                for canary in (_CANARY_AWS, _CANARY_GH, _CANARY_PASS):
                    assert_no_raw_secret(art1.content_bytes, canary)

                if fmt == ExportFormat.PDF:
                    assert art1.content_bytes.startswith(b"%PDF-1.4")
                    assert b"%%EOF" in art1.content_bytes
                    assert b"Blocked" in art1.content_bytes
                    assert b"[REDACTED:" in art1.content_bytes
                else:
                    text = art1.text()
                    assert "[REDACTED:" in text
                    doc = json.loads(text)
                    if fmt == ExportFormat.SARIF:
                        assert doc["version"] == "2.1.0"
                        assert "sarif-schema-2.1.0" in doc["$schema"]
                        assert len(doc["runs"]) == 1
                        assert len(doc["runs"][0]["results"]) == 2
                        assert doc["runs"][0]["properties"]["releaseDecision"] == "Blocked"
                    elif fmt == ExportFormat.CYCLONEDX:
                        assert doc["bomFormat"] == "CycloneDX"
                        assert doc["specVersion"] == "1.5"
                        assert doc["serialNumber"].startswith("urn:uuid:")
                        assert len(doc["components"]) == 2
                        assert len(doc["vulnerabilities"]) == 2
                    elif fmt == ExportFormat.SPDX:
                        assert doc["spdxVersion"] == "SPDX-2.3"
                        assert doc["dataLicense"] == "CC0-1.0"
                        assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
                        assert len(doc["packages"]) == 3  # root + 2 components
                    elif fmt == ExportFormat.JSON:
                        assert doc["release_gate"]["decision"] == "Blocked"
                        assert len(doc["findings"]) == 2

            # Verify audit events recorded both ALLOW and DENY
            audit_rows = db.query(AuthorizationAuditEventModel).all()
            decisions = {r.decision for r in audit_rows}
            assert "ALLOW" in decisions
            assert "DENY" in decisions
    finally:
        db_engine.dispose()


def test_securescan_ci_cli_end_to_end_exit_codes_and_exports(tmp_path: Path):
    """End-to-end CLI verification for exit codes, --strict, YAML policy, RBAC, and artifact generation."""
    # 1. Ready bundle via subprocess `python -m app.gateway.cli ci ...`
    ready_bundle = {
        "organization_id": "org-cli",
        "project_id": "proj-cli",
        "scan_id": "scan-cli-ready",
        "repo_revision": "c" * 40,
        "project_name": "cli-demo-app",
        "assessed_scopes": ["SECURITY"],
        "engine_results": [e.model_dump(mode="json") for e in _passing_engines()],
        "components": [c.model_dump(mode="json") for c in _components()],
        "as_of_time": _NOW.isoformat(),
    }
    ready_path = tmp_path / "ready_bundle.json"
    ready_path.write_text(json.dumps(ready_bundle), encoding="utf-8")

    out_dir = tmp_path / "artifacts"
    sarif_p = out_dir / "out.sarif.json"
    cdx_p = out_dir / "out.cdx.json"
    spdx_p = out_dir / "out.spdx.json"
    json_p = out_dir / "out.gate.json"
    pdf_p = out_dir / "out.gate.pdf"
    manifest_p = out_dir / "manifest.json"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "app.gateway.cli",
            "ci",
            "--input",
            str(ready_path),
            "--sarif",
            str(sarif_p),
            "--cyclonedx",
            str(cdx_p),
            "--spdx",
            str(spdx_p),
            "--json",
            str(json_p),
            "--pdf",
            str(pdf_p),
            "--digest-manifest",
            str(manifest_p),
        ],
        cwd=str(_BACKEND_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_READY, proc.stdout + proc.stderr
    assert "Ready within assessed scope" in proc.stdout
    for p in (sarif_p, cdx_p, spdx_p, json_p, pdf_p, manifest_p):
        assert p.is_file()
    assert pdf_p.read_bytes().startswith(b"%PDF-1.4")
    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    assert manifest["decision"] == "Ready within assessed scope"
    assert len(manifest["exports"]) == 5

    # 2. Conditionally ready: exit 0 normally, exit 1 under --strict
    med_finding = CanonicalFinding(
        finding_id=str(uuid4()),
        organization_id="org-cli",
        project_id="proj-cli",
        scan_id="scan-cli-cond",
        asset_id="repo-cli",
        category="sast",
        title=f"Advisory notice with secret {_CANARY_AWS}",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        evidence_state=EvidenceState.FAIL,
        engine_id="E06",
        engine_version="1.102.0",
        rule_id="R-MED",
        canonical_rule_id="R-MED",
        location=FindingLocation(file_path="app/main.py", start_line=10),
        provenance=FindingProvenance(
            engine_id="E06",
            tool_version="1.102.0",
            repo_revision="c" * 40,
            environment="isolated",
            scope="full",
            digest=sha256_hex("e06"),
            validation_method="adapter",
        ),
        authorization=AuthorizationMetadata(organization_id="org-cli", project_id="proj-cli"),
        fingerprint=sha256_hex("med-1"),
    )
    cond_bundle = dict(ready_bundle)
    cond_bundle["scan_id"] = "scan-cli-cond"
    cond_bundle["findings"] = [med_finding.model_dump(mode="json")]
    cond_path = tmp_path / "cond_bundle.json"
    cond_path.write_text(json.dumps(cond_bundle), encoding="utf-8")

    assert securescan_ci(["ci", "--input", str(cond_path)]) == EXIT_READY
    assert securescan_ci(["ci", "--input", str(cond_path), "--strict"]) == EXIT_CONDITIONAL_STRICT

    # 3. Blocked via YAML policy overriding MEDIUM threshold to 0
    strict_policy_path = tmp_path / "strict_policy.yaml"
    strict_policy_path.write_text(
        """
policy_id: zero-medium-policy
version: "1.0.0"
mandatory_engines: ["E03", "E05", "E06", "E10", "E11"]
mandatory_severities: ["CRITICAL", "HIGH", "MEDIUM"]
severity_thresholds:
  CRITICAL: 0
  HIGH: 0
  MEDIUM: 0
""",
        encoding="utf-8",
    )
    assert (
        securescan_ci(
            ["ci", "--input", str(cond_path), "--policy", str(strict_policy_path)]
        )
        == EXIT_BLOCKED
    )

    # 4. Insufficient evidence when required engine missing/errored -> exit 3
    insuff_bundle = dict(ready_bundle)
    insuff_bundle["scan_id"] = "scan-cli-insuff"
    insuff_bundle["engine_results"] = [
        e.model_dump(mode="json") for e in _passing_engines()[:-1]
    ]
    insuff_path = tmp_path / "insuff_bundle.json"
    insuff_path.write_text(json.dumps(insuff_bundle), encoding="utf-8")
    assert securescan_ci(["ci", "--input", str(insuff_path)]) == EXIT_INSUFFICIENT_EVIDENCE

    # 5. Live DB-authorized CLI check: authorized security_engineer succeeds, viewer denied (exit 4)
    db_url, db_engine, Session = _make_db(tmp_path)
    try:
        with Session() as db:
            owner = create_user(db, display_name="CLI Owner")
            viewer = create_user(db, display_name="CLI Viewer")
            db.commit()
            org, _ = bootstrap_organization_with_owner(
                db,
                creator_principal=AuthenticatedPrincipal(user_id=owner.id),
                name="CLI Org",
                slug="cli-org",
            )
            proj = create_project(db, organization_id=org.id, name="CLI Proj", slug="cli-proj")
            add_project_membership(
                db,
                organization_id=org.id,
                project_id=proj.id,
                user_id=owner.id,
                role_key="org_owner",
            )
            add_organization_membership(
                db, organization_id=org.id, user_id=viewer.id, role_key="viewer"
            )
            add_project_membership(
                db,
                organization_id=org.id,
                project_id=proj.id,
                user_id=viewer.id,
                role_key="viewer",
            )
            db.commit()

            auth_bundle = dict(ready_bundle)
            auth_bundle["organization_id"] = org.id
            auth_bundle["project_id"] = proj.id
            auth_bundle_path = tmp_path / "auth_bundle.json"
            auth_bundle_path.write_text(json.dumps(auth_bundle), encoding="utf-8")

            denied_out = tmp_path / "denied.sarif.json"
            assert (
                securescan_ci(
                    [
                        "ci",
                        "--input",
                        str(auth_bundle_path),
                        "--sarif",
                        str(denied_out),
                        "--db-url",
                        db_url,
                        "--principal-user-id",
                        viewer.id,
                    ]
                )
                == EXIT_UNAUTHORIZED
            )
            assert not denied_out.exists()

            allowed_out = tmp_path / "allowed.sarif.json"
            assert (
                securescan_ci(
                    [
                        "ci",
                        "--input",
                        str(auth_bundle_path),
                        "--sarif",
                        str(allowed_out),
                        "--db-url",
                        db_url,
                        "--principal-user-id",
                        owner.id,
                    ]
                )
                == EXIT_READY
            )
            assert allowed_out.is_file()
    finally:
        db_engine.dispose()

    # 6. Also verify root `securescan.py ci` wrapper dispatches cleanly
    root_proc = subprocess.run(
        [
            sys.executable,
            str(_REPO_ROOT / "securescan.py"),
            "ci",
            "--input",
            str(ready_path),
        ],
        cwd=str(_REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert root_proc.returncode == EXIT_READY, root_proc.stdout + root_proc.stderr
    assert "Ready within assessed scope" in root_proc.stdout

    # Ensure deterministic rendering works identically offline too
    art_offline = render_release_export(
        export_format=ExportFormat.JSON,
        gate_result=ReleaseGateEvaluator.evaluate(
            organization_id="org-cli",
            project_id="proj-cli",
            scan_id="scan-cli-cond",
            findings=[med_finding],
            engine_results=_passing_engines(),
            policy=ReleasePolicyPack(),
            as_of_time=_NOW,
        ),
        findings=[med_finding],
    )
    assert_no_raw_secret(art_offline.content_bytes, _CANARY_AWS)
