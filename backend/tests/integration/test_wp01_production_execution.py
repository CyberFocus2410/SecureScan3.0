"""WP-01 integration tests: production policy, separated API/worker, ownership, cancellation, redaction, and persistence."""
from __future__ import annotations

import io
import json
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.membership_service import bootstrap_organization_with_owner
from app.authorization.resource_isolation import create_tenant_project
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.core.storage_paths import audit_worktree_dir, evidence_audit_dir, resolve_existing_upload_dir
from app.execution.scheduler import ExecutionScheduler
from app.main import app as fastapi_app
from app.models.models import AuditEventModel, AuditModel, RepositoryModel, ToolRunModel
from app.sandbox.docker import DockerSandbox
from app.services.platform_foundation import create_user, link_external_identity
from app.workers import audit_worker


def _sqlite_session_factory(tmp_path: Path):
    db_path = tmp_path / "wp01_int.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("benign-app/app.py", "def add(a: int, b: int) -> int:\n    return a + b\n")
        zf.writestr("benign-app/requirements.txt", "fastapi==0.115.0\n")
    return buf.getvalue()


def test_separated_api_capability_and_admin_operations_without_secret_leaks(tmp_path: Path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(app_settings, "SECURESCAN_PROCESS_ROLE", "api")
    monkeypatch.setattr(app_settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(app_settings, "SANDBOX_ALLOW_HOSTED_SUBPROCESS", False)
    monkeypatch.setattr(app_settings, "SANDBOX_BACKEND", "auto")
    monkeypatch.setattr(app_settings, "ADMIN_TOOLS_TOKEN", "wp01-operator-secret-token")
    monkeypatch.setattr(app_settings, "EVIDENCE_STORAGE_DIR", tmp_path / "evidence")
    monkeypatch.setattr("app.sandbox.docker.DockerSandbox.is_available", lambda self: False)
    monkeypatch.setattr("app.sandbox.bubblewrap.BubblewrapSandbox.is_available", lambda self: False)

    heartbeats = [
        {
            "worker_id": "worker-node-01",
            "role": "worker",
            "queue": app_settings.RQ_QUEUE_NAME,
            "sandbox_backend": "docker",
            "isolation_verified": True,
            "active_jobs": 1,
            "sandbox_images_available": ["securescan-012b-static:local"],
            "updated_at": "2026-12-11T00:00:00+00:00",
        }
    ]
    monkeypatch.setattr("app.workers.worker_beacon.has_verified_isolated_worker", lambda: (True, "docker"))
    monkeypatch.setattr("app.api.v1.health.list_worker_heartbeats", lambda: heartbeats)
    monkeypatch.setattr("app.api.v1.health.get_queue_depth", lambda: 2)
    monkeypatch.setattr("app.api.v1.admin.list_worker_heartbeats", lambda: heartbeats)
    monkeypatch.setattr("app.api.v1.admin.get_queue_depth", lambda: 2)

    class _FakeWorker:
        def get_state(self) -> str:
            return "idle"

        def queue_names(self) -> list[str]:
            return [app_settings.RQ_QUEUE_NAME]

    class _FakeRedis:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ping(self) -> bool:
            return True

    monkeypatch.setattr("redis.Redis.from_url", lambda *a, **kw: _FakeRedis())
    monkeypatch.setattr("rq.Worker.all", lambda connection=None: [_FakeWorker()])

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)
        h = client.get("/api/v1/health")
        assert h.status_code == 200
        body = h.json()
        assert body["assessment_execution"]["status"] == "READY"
        assert body["assessment_execution"]["isolation_backend"] == "docker"
        assert body["telemetry"]["process_role"] == "api"
        assert body["telemetry"]["queue_depth"] == 2
        assert body["telemetry"]["active_worker_heartbeats"] == 1

        # If worker heartbeat disappears, API reports UNAVAILABLE even when REDIS/API are healthy
        monkeypatch.setattr("app.workers.worker_beacon.has_verified_isolated_worker", lambda: (False, None))
        h_no_worker = client.get("/api/v1/health")
        assert h_no_worker.status_code == 200
        assert h_no_worker.json()["assessment_execution"]["status"] == "UNAVAILABLE"

        # Default-deny on /api/v1/admin/operations
        assert client.get("/api/v1/admin/operations").status_code == 401
        assert client.get("/api/v1/admin/operations", headers={"Authorization": "Bearer wrong"}).status_code == 403

        ops = client.get(
            "/api/v1/admin/operations",
            headers={"Authorization": "Bearer wp01-operator-secret-token"},
        )
        assert ops.status_code == 200
        ops_text = ops.text
        assert "wp01-operator-secret-token" not in ops_text
        assert ops.json()["workers"]["count"] == 1
        assert ops.json()["queue"]["backlog_depth"] == 2
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_hosted_subprocess_blocked_by_admin_role_and_forged_ownership_rejected(tmp_path: Path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(app_settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(app_settings, "SANDBOX_ALLOW_HOSTED_SUBPROCESS", True)
    monkeypatch.setattr(app_settings, "SECURESCAN_PROCESS_ROLE", "worker")
    monkeypatch.setattr(audit_worker, "SessionLocal", SessionLocal)

    from app.authorization.interfaces import AuthenticatedPrincipal
    from app.authorization.permissions import PrincipalType

    with SessionLocal() as db:
        u1 = create_user(db, display_name="Admin User", email="admin@example.com", email_verified=True)
        p1 = AuthenticatedPrincipal(user_id=u1.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=p1, name="Org A", slug="org-a-wp01")
        proj_a = create_tenant_project(db, actor_principal=p1, organization_id=org_a.id, name="Proj A", slug="proj-a-wp01")

        u2 = create_user(db, display_name="Other Tenant", email="other@example.com", email_verified=True)
        p2 = AuthenticatedPrincipal(user_id=u2.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=p2, name="Org B", slug="org-b-wp01")
        proj_b = create_tenant_project(db, actor_principal=p2, organization_id=org_b.id, name="Proj B", slug="proj-b-wp01")

        repo_a = RepositoryModel(
            id=str(uuid.uuid4()),
            organization_id=org_a.id,
            project_id=proj_a.id,
            github_owner="org-a",
            github_repo="app-a",
            canonical_url="https://github.com/org-a/app-a",
        )
        db.add(repo_a)
        db.flush()

        # Case 1: Production with SANDBOX_ALLOW_HOSTED_SUBPROCESS=True fails closed even with org/project owner
        aud_hosted = AuditModel(
            id=str(uuid.uuid4()),
            organization_id=org_a.id,
            project_id=proj_a.id,
            claimed_by_user_id=u1.id,
            repository_id=repo_a.id,
            session_id="sess-admin",
            scopes=["SECURITY"],
            status="QUEUED",
            current_stage="QUEUED",
        )
        # Case 2: Forged ownership (audit org B points to repo owned by org A)
        aud_forged = AuditModel(
            id=str(uuid.uuid4()),
            organization_id=org_b.id,
            project_id=proj_b.id,
            claimed_by_user_id=u2.id,
            repository_id=repo_a.id,
            session_id="sess-forged",
            scopes=["SECURITY"],
            status="QUEUED",
            current_stage="QUEUED",
        )
        db.add_all([aud_hosted, aud_forged])
        db.commit()
        hosted_id, forged_id = aud_hosted.id, aud_forged.id

    audit_worker.execute_scan_pipeline(hosted_id)
    audit_worker.execute_scan_pipeline(forged_id)

    with SessionLocal() as db:
        a1 = db.get(AuditModel, hosted_id)
        a2 = db.get(AuditModel, forged_id)
        assert a1 is not None and a1.status == "FAILED"
        assert a2 is not None and a2.status == "FAILED"
        events_2 = db.query(AuditEventModel).filter(AuditEventModel.audit_id == forged_id).all()
        assert any("ownership" in e.message.lower() for e in events_2)
    engine.dispose()


def test_duplicate_admission_and_queued_or_cooperative_cancellation_never_complete(tmp_path: Path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(app_settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(app_settings, "WORKTREE_STORAGE_DIR", tmp_path / "worktrees")
    monkeypatch.setattr(app_settings, "EVIDENCE_STORAGE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(app_settings, "TRUSTED_FRONTEND_ORIGINS", ["http://127.0.0.1:3000"])
    monkeypatch.setattr(DockerSandbox, "is_available", lambda self: True)
    monkeypatch.setattr(audit_worker, "SessionLocal", SessionLocal)

    import app.api.v1.audits as audits_api

    monkeypatch.setattr(audits_api, "execute_import_pipeline", lambda aid: None)

    # Idempotent scheduler admission check
    sched = ExecutionScheduler(tmp_path / "evidence" / "execution_scheduler.db")
    j1 = sched.enqueue(tenant_id="t1", engine_id="semgrep", idempotency_key="same-key")
    j2 = sched.enqueue(tenant_id="t1", engine_id="semgrep", idempotency_key="same-key")
    assert j1.job_id == j2.job_id

    with SessionLocal() as db:
        u = create_user(db, display_name="Owner", email="cancel-owner@example.com", email_verified=True)
        link_external_identity(db, user_id=u.id, provider_name="google", issuer="https://accounts.google.com", subject="g-can")
        sess = issue_authenticated_session(db, user=u, issuer="https://accounts.google.com", subject="g-can", provider_name="google")
        db.commit()
        cred, csrf = sess.raw_credential, sess.csrf_token

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)
        headers = {
            "Cookie": f"{session_cookie_name(app_settings)}={cred}",
            "X-CSRF-Token": csrf,
            "Origin": "http://127.0.0.1:3000",
        }
        org_id = client.post("/api/v1/organizations", headers=headers, json={"name": "CancelOrg", "slug": "cancel-org"}).json()["id"]
        proj_id = client.post(f"/api/v1/organizations/{org_id}/projects", headers=headers, json={"name": "CancelProj", "slug": "cancel-proj"}).json()["id"]
        up = client.post(
            "/api/v1/repositories/upload",
            headers=headers,
            data={"organization_id": org_id, "project_id": proj_id},
            files={"file": ("benign.zip", _zip_bytes(), "application/zip")},
        )
        assert up.status_code == 201
        repo_id = up.json()["id"]

        # First audit queued
        res1 = client.post("/api/v1/audits", headers=headers, json={"repository_id": repo_id, "scopes": ["SECURITY"], "organization_id": org_id, "project_id": proj_id})
        assert res1.status_code == 202
        audit_id_1 = res1.json()["audit_id"]

        # Duplicate active audit admission blocked with 409
        res_dup = client.post("/api/v1/audits", headers=headers, json={"repository_id": repo_id, "scopes": ["SECURITY"], "organization_id": org_id, "project_id": proj_id})
        assert res_dup.status_code == 409

        # Cancel queued audit -> FAILED / CANCELLED
        cancel_res = client.post(f"/api/v1/audits/{audit_id_1}/cancel", headers=headers)
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == "FAILED"

        # Cancelled audit cannot run if worker picks it up later
        audit_worker.execute_scan_pipeline(audit_id_1)
        with SessionLocal() as db:
            row1 = db.get(AuditModel, audit_id_1)
            assert row1 is not None and row1.status == "FAILED" and row1.current_stage == "CANCELLED"

        # Second audit: active SCANNING default cancel still returns 409; cooperative=true succeeds
        res2 = client.post("/api/v1/audits", headers=headers, json={"repository_id": repo_id, "scopes": ["SECURITY"], "organization_id": org_id, "project_id": proj_id})
        assert res2.status_code == 202
        audit_id_2 = res2.json()["audit_id"]

        with SessionLocal() as db:
            a2 = db.get(AuditModel, audit_id_2)
            assert a2 is not None
            a2.status = "SCANNING"
            a2.current_stage = "SCANNING"
            db.commit()

        assert client.post(f"/api/v1/audits/{audit_id_2}/cancel", headers=headers).status_code == 409
        coop = client.post(f"/api/v1/audits/{audit_id_2}/cancel?cooperative=true", headers=headers)
        assert coop.status_code == 200
        assert coop.json()["cancel_requested"] is True

        # Reset to QUEUED with cancel_requested preserved in coverage_json; worker must abort cleanly as FAILED/CANCELLED
        with SessionLocal() as db:
            a2 = db.get(AuditModel, audit_id_2)
            assert a2 is not None
            a2.status = "QUEUED"
            a2.current_stage = "QUEUED"
            db.commit()

        audit_worker.execute_scan_pipeline(audit_id_2)
        with SessionLocal() as db:
            a2 = db.get(AuditModel, audit_id_2)
            assert a2 is not None and a2.status == "FAILED" and a2.current_stage == "CANCELLED"
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_benign_authorized_assessment_evidence_persists_across_session_restart_and_docker_sandbox(tmp_path: Path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(app_settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(app_settings, "WORKTREE_STORAGE_DIR", tmp_path / "worktrees")
    monkeypatch.setattr(app_settings, "EVIDENCE_STORAGE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(app_settings, "REPORTS_STORAGE_DIR", tmp_path / "reports")
    monkeypatch.setattr(app_settings, "TRUSTED_FRONTEND_ORIGINS", ["http://127.0.0.1:3000"])
    monkeypatch.setattr("app.services.reports.REPORTS_STORAGE_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(audit_worker, "SessionLocal", SessionLocal)

    # Verify live Docker sandbox executes benign workload safely with hardened flags
    sb = DockerSandbox(default_image="securescan-012b-static:local")
    assert sb.is_available() is True
    fixture_dir = tmp_path / "benign_container_fixture"
    fixture_dir.mkdir(parents=True, exist_ok=True)
    (fixture_dir / "hello.py").write_text("print('benign')\n", encoding="utf-8")
    code, out, err, _dur = sb.execute(
        ["python3", "-c", "import pathlib; print('DOCKER_SANDBOX_VERIFIED', pathlib.Path('/repo/hello.py').exists())"],
        fixture_dir,
        timeout_seconds=30,
        limits_override={"job_id": "wp01-live-check"},
    )
    assert code == 0, f"Docker benign execution failed: {err}"
    assert "DOCKER_SANDBOX_VERIFIED True" in out

    import app.api.v1.audits as audits_api
    monkeypatch.setattr(audits_api, "execute_import_pipeline", lambda aid: None)

    with SessionLocal() as db:
        u = create_user(db, display_name="Persistence User", email="persist@example.com", email_verified=True)
        link_external_identity(db, user_id=u.id, provider_name="google", issuer="https://accounts.google.com", subject="g-persist")
        sess = issue_authenticated_session(db, user=u, issuer="https://accounts.google.com", subject="g-persist", provider_name="google")
        db.commit()
        cred, csrf = sess.raw_credential, sess.csrf_token

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)
        headers = {
            "Cookie": f"{session_cookie_name(app_settings)}={cred}",
            "X-CSRF-Token": csrf,
            "Origin": "http://127.0.0.1:3000",
        }
        org_id = client.post("/api/v1/organizations", headers=headers, json={"name": "PersistOrg", "slug": "persist-org"}).json()["id"]
        proj_id = client.post(f"/api/v1/organizations/{org_id}/projects", headers=headers, json={"name": "PersistProj", "slug": "persist-proj"}).json()["id"]
        up = client.post(
            "/api/v1/repositories/upload",
            headers=headers,
            data={"organization_id": org_id, "project_id": proj_id},
            files={"file": ("benign.zip", _zip_bytes(), "application/zip")},
        )
        assert up.status_code == 201
        repo_id = up.json()["id"]

        # Verify tenant-scoped upload directory exists
        staged = resolve_existing_upload_dir(repo_id, organization_id=org_id, project_id=proj_id, base_dir=tmp_path / "worktrees")
        assert staged is not None and f"org_{org_id}__proj_{proj_id}" in str(staged)

        aud = client.post("/api/v1/audits", headers=headers, json={"repository_id": repo_id, "scopes": ["SECURITY"], "organization_id": org_id, "project_id": proj_id})
        assert aud.status_code == 202
        audit_id = aud.json()["audit_id"]

        # Execute pipeline (uses tenant-scoped worktree & purges it reliably on completion)
        audit_worker.execute_scan_pipeline(audit_id)

        wt = audit_worktree_dir(audit_id, organization_id=org_id, project_id=proj_id, base_dir=tmp_path / "worktrees")
        assert not wt.exists(), "Worker must purge ephemeral worktree after scan completion."

        ev_dir = evidence_audit_dir(audit_id, organization_id=org_id, project_id=proj_id, base_dir=tmp_path / "evidence")
        receipt_file = ev_dir / "execution_receipt.json"
        ledger_file = ev_dir / "teardown_ledger.jsonl"
        assert receipt_file.exists()
        assert ledger_file.exists()
        receipt_data = json.loads(receipt_file.read_text(encoding="utf-8"))
        assert receipt_data["audit_id"] == audit_id
        assert receipt_data["inputs_digest"]

        # Simulate control-plane restart: dispose & re-open DB engine from same SQLite file
        fastapi_app.dependency_overrides.clear()
        engine.dispose()

        engine_restarted, SessionRestarted = _sqlite_session_factory(tmp_path)
        try:
            def override_db_2():
                with SessionRestarted() as db:
                    yield db

            fastapi_app.dependency_overrides[get_db] = override_db_2
            client2 = TestClient(fastapi_app)
            persisted_audit = client2.get(f"/api/v1/audits/{audit_id}", headers={"Cookie": f"{session_cookie_name(app_settings)}={cred}"})
            assert persisted_audit.status_code == 200
            assert persisted_audit.json()["status"] in ("COMPLETED", "PARTIAL")
            assert receipt_file.exists()
        finally:
            fastapi_app.dependency_overrides.clear()
            engine_restarted.dispose()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
