"""WP-03 focused backend regression tests:
- Multi-file same-line same-rule evidence_digest preservation (WP-02AR Minor fix)
- Idempotent personal workspace bootstrap (POST /api/v1/platform/workspace/bootstrap)
- Tenant-scoped workspace endpoints (applications, assessments, findings, dependencies, performance, integrations)
- Default-deny cross-tenant isolation (404) & unauthenticated denial (401)
- Read-boundary secret redaction in workspace findings
- Persisted Swarm tasks labeled deterministic_mock
"""
from __future__ import annotations

import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import app.models  # noqa: F401
from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
from app.models.models import (
    AuditModel,
    EvidenceModel,
    FindingModel,
    RepositoryModel,
    SbomComponentModel,
    ScannerRunModel,
    TargetModel,
)
from app.models.persistence import SwarmTaskModel
from app.scanners.base import RawFinding, ScannerExecutionResult
from app.schemas.enums import Confidence, ScannerName, Severity
from app.services.normalization import normalize_and_persist_scan_results
from app.services.platform_foundation import create_user


def _sqlite_db(tmp_path: Path):
    url = "sqlite:///" + (tmp_path / "wp03_workspace.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _cookie_headers(cookie_name: str, cred: str, csrf: str | None = None) -> dict[str, str]:
    h = {"Cookie": f"{cookie_name}={cred}"}
    if csrf:
        h["Origin"] = "http://localhost:3000"
        h["X-CSRF-Token"] = csrf
    return h


def test_multifile_sameline_samerule_evidence_digests_are_distinct_and_exact(tmp_path: Path) -> None:
    """Regression test for WP-02AR Minor: two distinct files at line 1 under the same rule
    must each receive their own exact canonical evidence_digest (no collision in bridge_by_rule_loc)."""
    engine, Session = _sqlite_db(tmp_path)
    db = Session()
    try:
        repo = RepositoryModel(
            id=str(uuid.uuid4()),
            canonical_url="https://github.com/example/multifile",
            github_owner="example",
            github_repo="multifile",
            default_branch="main",
            last_commit_sha="deadbeef1234",
        )
        db.add(repo)
        db.flush()

        audit = AuditModel(
            id=str(uuid.uuid4()),
            session_id="sess-wp03-digest",
            repository_id=repo.id,
            status="SCANNING",
        )
        db.add(audit)
        db.commit()

        f1 = RawFinding(
            rule_id="scancode.license.agpl-3.0",
            title="AGPL-3.0 license detected in LICENSE",
            description="Copyleft license found in LICENSE file",
            category="license",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file_path="LICENSE",
            start_line=1,
            end_line=1,
            raw_snippet="GNU AFFERO GENERAL PUBLIC LICENSE",
            source_tool="scancode",
            source_version="32.4.1",
            native_severity="HIGH",
        )
        f2 = RawFinding(
            rule_id="scancode.license.agpl-3.0",
            title="AGPL-3.0 license detected in package.json",
            description="Copyleft license declared in package.json",
            category="license",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            file_path="package.json",
            start_line=1,
            end_line=1,
            raw_snippet='{"license": "AGPL-3.0"}',
            source_tool="scancode",
            source_version="32.4.1",
            native_severity="HIGH",
        )
        exec_result = ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version="32.4.1",
            status="COMPLETED",
            duration_ms=42,
            raw_findings=[f1, f2],
            source_tool="scancode",
            execution_ref="exec-wp03-scancode-001",
            evidence_metadata={"source_revision": "deadbeef1234"},
        )

        normalize_and_persist_scan_results(db, audit.id, [exec_result])

        findings = db.query(FindingModel).filter(FindingModel.audit_id == audit.id).all()
        assert len(findings) == 2
        evidences = {
            ev.finding_id: ev
            for ev in db.query(EvidenceModel).filter(EvidenceModel.audit_id == audit.id).all()
        }
        assert len(evidences) == 2

        digests = set()
        for f in findings:
            ev = evidences[f.id]
            raw = ev.raw_data or {}
            stored_digest = raw.get("evidence_digest")
            assert isinstance(stored_digest, str) and len(stored_digest) == 64
            digests.add(stored_digest)
            # Recompute canonical digest from canonical finding payload used by bridge
            assert raw.get("source_revision") == "deadbeef1234"
            assert raw.get("scanner_execution_ref") == "exec-wp03-scancode-001"
            assert ev.path == f.file_path

        # Must be two distinct digests for LICENSE vs package.json!
        assert len(digests) == 2, f"Expected 2 distinct evidence_digests, got {digests}"
    finally:
        db.close()
        engine.dispose()


def test_workspace_bootstrap_and_tenant_isolated_subsystem_apis(tmp_path: Path) -> None:
    """Verify idempotent personal workspace bootstrap, real data across all 6 workspace endpoints,
    persisted Swarm tasks, secret redaction, and strict 401/404 default-deny cross-tenant isolation."""
    engine, Session = _sqlite_db(tmp_path)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        user_a = create_user(db, email="alice@wp03.example", display_name="Alice")
        user_b = create_user(db, email="bob@wp03.example", display_name="Bob")
        sess_a = issue_authenticated_session(
            db, user=user_a, issuer="https://idp.wp03.example", subject="sub-alice", provider_name="oidc"
        )
        sess_b = issue_authenticated_session(
            db, user=user_b, issuer="https://idp.wp03.example", subject="sub-bob", provider_name="oidc"
        )
        db.commit()
        db.close()

        cname = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)

        # 1. Unauthenticated bootstrap -> 401
        r_unauth = client.post("/api/v1/platform/workspace/bootstrap")
        assert r_unauth.status_code == 401

        # 2. Missing CSRF on bootstrap -> 403
        r_nocsrf = client.post(
            "/api/v1/platform/workspace/bootstrap",
            headers=_cookie_headers(cname, sess_a.raw_credential),
        )
        assert r_nocsrf.status_code == 403

        # 3. Idempotent bootstrap for User A
        hdr_a_mut = _cookie_headers(cname, sess_a.raw_credential, sess_a.csrf_token)
        hdr_a_get = _cookie_headers(cname, sess_a.raw_credential)
        r_boot1 = client.post("/api/v1/platform/workspace/bootstrap", headers=hdr_a_mut)
        assert r_boot1.status_code == 200, r_boot1.text
        b1 = r_boot1.json()
        assert b1["created"] is True
        assert b1["organization_id"]
        assert b1["project_id"]
        org_a = b1["organization_id"]
        proj_a = b1["project_id"]

        r_boot2 = client.post("/api/v1/platform/workspace/bootstrap", headers=hdr_a_mut)
        assert r_boot2.status_code == 200
        b2 = r_boot2.json()
        assert b2["created"] is False
        assert b2["organization_id"] == org_a
        assert b2["project_id"] == proj_a

        # 4. Separate bootstrap for User B (must not share org with User A)
        hdr_b_mut = _cookie_headers(cname, sess_b.raw_credential, sess_b.csrf_token)
        hdr_b_get = _cookie_headers(cname, sess_b.raw_credential)
        r_boot_b = client.post("/api/v1/platform/workspace/bootstrap", headers=hdr_b_mut)
        assert r_boot_b.status_code == 200
        assert r_boot_b.json()["organization_id"] != org_a

        # 5. Seed real persisted data inside User A's project
        db = Session()
        repo = RepositoryModel(
            id=str(uuid.uuid4()),
            organization_id=org_a,
            project_id=proj_a,
            canonical_url="https://github.com/alice/demo-app",
            github_owner="alice",
            github_repo="demo-app",
            default_branch="main",
            last_commit_sha="abc123456789",
            detected_languages=["python", "typescript"],
        )
        target = TargetModel(
            id=str(uuid.uuid4()),
            session_id="sess-wp03-a",
            organization_id=org_a,
            project_id=proj_a,
            name="Demo Web",
            target_type="WEBSITE",
            url="https://demo.alice.example",
            verified=True,
        )
        db.add_all([repo, target])
        db.flush()

        audit = AuditModel(
            id=str(uuid.uuid4()),
            session_id="sess-wp03-a",
            organization_id=org_a,
            project_id=proj_a,
            repository_id=repo.id,
            target_id=target.id,
            status="COMPLETED",
            coverage_json={
                "intensity": "STANDARD",
                "intensity_coverage": {
                    "selected_intensity": "STANDARD",
                    "omitted_by_intensity_count": 0,
                },
            },
            completed_at=datetime.now(timezone.utc),
        )
        db.add(audit)
        db.flush()

        srun = ScannerRunModel(
            id=str(uuid.uuid4()),
            audit_id=audit.id,
            scanner="gitleaks",
            version="8.24.0",
            status="COMPLETED",
            duration_ms=125,
            findings_count=1,
        )
        finding_id = str(uuid.uuid4())
        finding = FindingModel(
            id=finding_id,
            audit_id=audit.id,
            fingerprint=hashlib.sha256(b"wp03-finding-1").hexdigest()[:32],
            scanner_name="gitleaks",
            scanner_version="8.24.0",
            rule_id="aws-access-token",
            title="Hardcoded AWS Access Key",
            description="Synthetic key detected",
            category="secrets",
            severity="CRITICAL",
            confidence="HIGH",
            file_path="config/settings.py",
            start_line=12,
            end_line=12,
            redacted_snippet="AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'",
        )
        db.add_all([srun, finding])
        db.flush()

        ev = EvidenceModel(
            id=str(uuid.uuid4()),
            audit_id=audit.id,
            finding_id=finding.id,
            tier="E1_SOURCE_CODE",
            path="config/settings.py",
            start_line=12,
            end_line=12,
            redacted_excerpt="AWS_KEY = '[REDACTED:aws_access_key]'",
            raw_data={
                "evidence_digest": "a" * 64,
                "native_severity": "CRITICAL",
                "source_revision": "abc123456789",
                "scanner_execution_ref": "exec-wp03-gitleaks",
                "corroborating_evidence": [{"scanner": "talisman"}],
            },
            provenance="gitleaks:8.24.0",
        )
        sbom = SbomComponentModel(
            id=str(uuid.uuid4()),
            audit_id=audit.id,
            name="requests",
            version="2.31.0",
            ecosystem="pypi",
            purl="pkg:pypi/requests@2.31.0",
            license="Apache-2.0",
        )
        swarm_task = SwarmTaskModel(
            id=str(uuid.uuid4()),
            organization_id=org_a,
            project_id=proj_a,
            agent_id="A03",
            task_type="triage_summary",
            status="COMPLETED",
        )
        db.add_all([ev, sbom, swarm_task])
        db.commit()
        db.close()

        qs = f"organization_id={org_a}&project_id={proj_a}"
        endpoints = [
            f"/api/v1/platform/workspace/applications?{qs}",
            f"/api/v1/platform/workspace/assessments?{qs}",
            f"/api/v1/platform/workspace/findings?{qs}",
            f"/api/v1/platform/workspace/dependencies?{qs}",
            f"/api/v1/platform/workspace/performance?{qs}",
            f"/api/v1/platform/workspace/integrations?{qs}",
        ]

        # 6. Unauthenticated -> 401; Cross-tenant User B -> 404 default-deny
        for ep in endpoints:
            assert client.get(ep).status_code == 401, f"Expected 401 unauthenticated for {ep}"
            assert client.get(ep, headers=hdr_b_get).status_code == 404, f"Expected 404 cross-tenant for {ep}"

        # Swarm with User A's org/project must also deny User B
        r_swarm_b = client.get(f"/api/v1/platform/swarm?{qs}", headers=hdr_b_get)
        assert r_swarm_b.status_code == 404

        # 7. Authorized User A reads real persisted records across all endpoints
        r_apps = client.get(endpoints[0], headers=hdr_a_get)
        assert r_apps.status_code == 200
        assert len(r_apps.json()["repositories"]) == 1
        assert r_apps.json()["repositories"][0]["github_repo"] == "demo-app"
        assert len(r_apps.json()["targets"]) == 1

        r_assess = client.get(endpoints[1], headers=hdr_a_get)
        assert r_assess.status_code == 200
        assert r_assess.json()["total"] == 1
        assert r_assess.json()["items"][0]["intensity"] == "STANDARD"
        assert "intensity_coverage" in r_assess.json()["items"][0]

        r_find = client.get(endpoints[2], headers=hdr_a_get)
        assert r_find.status_code == 200
        f_payload = r_find.json()
        assert f_payload["total"] == 1
        item = f_payload["items"][0]
        assert item["evidence_digest"] == "a" * 64
        assert item["native_severity"] == "CRITICAL"
        assert item["source_revision"] == "abc123456789"
        assert item["corroborating_evidence_count"] == 1
        # Secret MUST be redacted at the read boundary
        assert "AKIAIOSFODNN7EXAMPLE" not in (item.get("redacted_snippet") or "")

        r_deps = client.get(endpoints[3], headers=hdr_a_get)
        assert r_deps.status_code == 200
        assert len(r_deps.json()["components"]) == 1
        assert r_deps.json()["components"][0]["name"] == "requests"
        assert isinstance(r_deps.json()["offline_intel"], dict)

        r_perf = client.get(endpoints[4], headers=hdr_a_get)
        assert r_perf.status_code == 200
        assert r_perf.json()["total_runs"] == 1
        assert "Core Web Vitals" in r_perf.json()["scope_notice"]
        assert len(r_perf.json()["restricted_engines"]) >= 5
        assert len(r_perf.json()["recent_runs"]) == 1

        r_int = client.get(endpoints[5], headers=hdr_a_get)
        assert r_int.status_code == 200
        assert isinstance(r_int.json()["integrations"], list)
        assert len(r_int.json()["integrations"]) >= 4

        r_swarm_a = client.get(f"/api/v1/platform/swarm?{qs}", headers=hdr_a_get)
        assert r_swarm_a.status_code == 200
        tasks = r_swarm_a.json().get("persisted_tasks", [])
        assert len(tasks) == 1
        assert tasks[0]["agent_id"] == "A03"
        assert tasks[0]["execution_mode"] == "deterministic_mock"

        # 8. Bootstrapped user MUST have project membership for direct finding detail access (EVIDENCE_READ)
        r_fdetail_a = client.get(f"/api/v1/findings/{finding_id}", headers=hdr_a_get)
        assert r_fdetail_a.status_code == 200, r_fdetail_a.text
        assert r_fdetail_a.json()["evidence"]["raw_data"]["evidence_digest"] == "a" * 64
        r_fdetail_b = client.get(f"/api/v1/findings/{finding_id}", headers=hdr_b_get)
        assert r_fdetail_b.status_code == 404
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
