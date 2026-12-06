"""Integration tests for Audits & Repositories API endpoints."""
import uuid
import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


@pytest.fixture
def mock_queue(monkeypatch):
    """Exercise control-plane contracts with a fake verified runner and inert queue."""
    from contextlib import nullcontext
    from unittest.mock import Mock

    monkeypatch.setattr("app.core.assessment_execution.execution_capabilities", lambda: {"static": "AVAILABLE"})
    monkeypatch.setattr("redis.Redis.from_url", lambda *args, **kwargs: nullcontext())
    queue = Mock()
    monkeypatch.setattr("rq.Queue", lambda *args, **kwargs: queue)
    return queue


def test_repository_lifecycle_and_canonicalization():
    session_id = str(uuid.uuid4())
    headers = {"X-Session-ID": session_id}

    # 1. Create repository
    payload = {
        "github_url": "https://github.com/fastapi/fastapi.git",
        "branch": "master"
    }
    res = client.post("/api/v1/repositories", json=payload, headers=headers)
    assert res.status_code == 200
    repo_data = res.json()
    assert repo_data["github_owner"] == "fastapi"
    assert repo_data["github_repo"] == "fastapi"
    assert repo_data["canonical_url"] == "https://github.com/fastapi/fastapi"
    repo_id = repo_data["id"]

    # 2. Get repository by ID
    get_res = client.get(f"/api/v1/repositories/{repo_id}", headers=headers)
    assert get_res.status_code == 200
    assert get_res.json()["id"] == repo_id


def test_audit_submission_and_event_stream(mock_queue):
    session_id = str(uuid.uuid4())
    headers = {"X-Session-ID": session_id}

    # 1. Register repo
    repo_res = client.post(
        "/api/v1/repositories",
        json={"github_url": "https://github.com/pallets/flask"},
        headers=headers
    )
    repo_id = repo_res.json()["id"]

    # 2. Start audit -> 202 Accepted
    audit_res = client.post(
        "/api/v1/audits",
        json={"repository_id": repo_id, "scopes": ["SECURITY", "DPDP"]},
        headers=headers
    )
    assert audit_res.status_code == 202
    audit_data = audit_res.json()
    audit_id = audit_data["audit_id"]
    assert audit_data["status"] == "QUEUED"
    assert "poll_url" in audit_data

    # 3. Get audit status
    status_res = client.get(f"/api/v1/audits/{audit_id}", headers=headers)
    assert status_res.status_code == 200
    assert status_res.json()["id"] == audit_id

    # 4. Get audit events stream
    events_res = client.get(f"/api/v1/audits/{audit_id}/events", headers=headers)
    assert events_res.status_code == 200
    events = events_res.json()
    assert len(events) >= 1
    assert events[0]["stage"] in ("QUEUED", "IMPORTING")


def test_audit_deduplication_409(mock_queue):
    session_id = str(uuid.uuid4())
    headers = {"X-Session-ID": session_id}

    # Register repo
    repo_res = client.post(
        "/api/v1/repositories",
        json={"github_url": "https://github.com/django/django"},
        headers=headers
    )
    repo_id = repo_res.json()["id"]

    # Submit first audit
    first_res = client.post(
        "/api/v1/audits",
        json={"repository_id": repo_id, "scopes": ["SECURITY"]},
        headers=headers
    )
    assert first_res.status_code == 202

    # Submit second identical active audit in same session -> 409 Conflict
    dup_res = client.post(
        "/api/v1/audits",
        json={"repository_id": repo_id, "scopes": ["SECURITY"]},
        headers=headers
    )
    assert dup_res.status_code == 409
    err = dup_res.json()
    assert err["error"]["code"] == "ERR_DUPLICATE_ACTIVE_AUDIT"


def test_session_concurrency_quota_429(mock_queue):
    session_id = str(uuid.uuid4())
    headers = {"X-Session-ID": session_id}

    # Register 3 different repositories
    repos = []
    for name in ["repo-a", "repo-b", "repo-c"]:
        r = client.post(
            "/api/v1/repositories",
            json={"github_url": f"https://github.com/org-{session_id[:6]}/{name}"},
            headers=headers
        )
        repos.append(r.json()["id"])

    # Launch audit 1 (Quota limit = 2)
    res1 = client.post("/api/v1/audits", json={"repository_id": repos[0]}, headers=headers)
    assert res1.status_code == 202

    # Launch audit 2
    res2 = client.post("/api/v1/audits", json={"repository_id": repos[1]}, headers=headers)
    assert res2.status_code == 202

    # Launch audit 3 -> Must trigger 429 Quota Exceeded!
    res3 = client.post("/api/v1/audits", json={"repository_id": repos[2]}, headers=headers)
    assert res3.status_code == 429
    err = res3.json()
    assert err["error"]["code"] == "ERR_QUOTA_EXCEEDED"


def test_at15_cross_session_isolation_403(mock_queue):
    """AT-15 (Access control portion): Cross-session audit access is denied."""
    session_a = str(uuid.uuid4())
    session_b = str(uuid.uuid4())

    # Session A creates repository and starts audit
    repo_res = client.post(
        "/api/v1/repositories",
        json={"github_url": f"https://github.com/private-corp/service-{session_a[:6]}"},
        headers={"X-Session-ID": session_a}
    )
    repo_id = repo_res.json()["id"]

    audit_res = client.post(
        "/api/v1/audits",
        json={"repository_id": repo_id},
        headers={"X-Session-ID": session_a}
    )
    audit_id = audit_res.json()["audit_id"]

    # Session B attempts to read Session A's audit -> 403 Forbidden!
    forbidden_res = client.get(
        f"/api/v1/audits/{audit_id}",
        headers={"X-Session-ID": session_b}
    )
    assert forbidden_res.status_code == 403
    err = forbidden_res.json()
    assert err["error"]["code"] == "ERR_UNAUTHORIZED_SESSION"

    # Session B attempts to read Session A's audit events -> 403 Forbidden!
    events_forbidden = client.get(
        f"/api/v1/audits/{audit_id}/events",
        headers={"X-Session-ID": session_b}
    )
    assert events_forbidden.status_code == 403


def test_ungranted_repository_cannot_be_read_or_audited():
    owner = {"X-Session-ID": str(uuid.uuid4())}
    other = {"X-Session-ID": str(uuid.uuid4())}
    res = client.post("/api/v1/repositories", json={"github_url": "https://github.com/test/owner-bound"}, headers=owner)
    assert res.status_code == 200
    repo_id = res.json()["id"]
    assert client.get(f"/api/v1/repositories/{repo_id}", headers=other).status_code == 403
    assert client.post("/api/v1/audits", json={"repository_id": repo_id}, headers=other).status_code == 403


def test_same_public_url_does_not_grant_access_to_existing_metadata():
    owner = {"X-Session-ID": str(uuid.uuid4())}
    other = {"X-Session-ID": str(uuid.uuid4())}
    url = "https://github.com/example/scope-metadata"
    first = client.post("/api/v1/repositories", json={"github_url": url, "branch": "owner-branch"}, headers=owner)
    second = client.post("/api/v1/repositories", json={"github_url": url, "branch": "main"}, headers=other)
    assert first.status_code == second.status_code == 200
    assert first.json()["id"] != second.json()["id"]
    assert second.json()["default_branch"] == "main"
    assert client.get("/api/v1/repositories/" + first.json()["id"], headers=other).status_code == 403


def test_cancelled_job_cannot_be_claimed(db_session, monkeypatch, mock_queue):
    from app.models.models import AuditModel
    from app.workers.audit_worker import execute_scan_pipeline

    owner = {"X-Session-ID": str(uuid.uuid4())}
    repo = client.post("/api/v1/repositories", json={"github_url": "https://github.com/example/cancel-fixture"}, headers=owner)
    audit_id = client.post("/api/v1/audits", json={"repository_id": repo.json()["id"]}, headers=owner).json()["audit_id"]
    assert client.post(f"/api/v1/audits/{audit_id}/cancel", headers=owner).status_code == 200

    def forbid_clone(*args, **kwargs):
        pytest.fail("Cancelled audit must never reach the repository importer.")

    monkeypatch.setattr("app.workers.audit_worker.clone_shallow_worktree", forbid_clone)
    execute_scan_pipeline(audit_id)
    assert db_session.get(AuditModel, audit_id).current_stage == "CANCELLED"

    running = db_session.get(AuditModel, audit_id)
    running.status = "SCANNING"
    running.current_stage = "SCANNING"
    db_session.commit()
    assert client.post(f"/api/v1/audits/{audit_id}/cancel", headers=owner).status_code == 409
    execute_scan_pipeline(audit_id)
    db_session.refresh(running)
    assert running.status == "SCANNING"



def test_historical_reports_keep_original_bytes_and_reject_other_sessions(db_session, tmp_path, monkeypatch, mock_queue):
    from datetime import datetime, timedelta
    from app.models.models import ReportArtifactModel

    owner = {"X-Session-ID": str(uuid.uuid4())}
    other = {"X-Session-ID": str(uuid.uuid4())}
    repo = client.post("/api/v1/repositories", json={"github_url": "https://github.com/example/history-fixture"}, headers=owner)
    audit_id = client.post("/api/v1/audits", json={"repository_id": repo.json()["id"]}, headers=owner).json()["audit_id"]
    file = tmp_path / "existing.json"
    original = b'{"original":true}'
    file.write_bytes(original)
    monkeypatch.setattr("app.services.reports.REPORTS_STORAGE_DIR", str(tmp_path))
    artifact = ReportArtifactModel(
        audit_id=audit_id, format="json", status="COMPLETED", safe_storage_key=str(file),
        expires_at=datetime.utcnow() + timedelta(hours=1),
    )
    db_session.add(artifact)
    db_session.commit()
    path = f"/api/v1/reports/{artifact.id}"
    assert client.get(path + "/download", headers=other).status_code == 403
    assert client.get(f"/api/v1/audits/{audit_id}/security/findings", headers=other).status_code == 403
    assert client.get(f"/api/v1/audits/{audit_id}/remediations", headers=other).status_code == 403
    assert client.get(path, headers=owner).json()["evidence_status"] == "REASSESSMENT_REQUIRED"
    response = client.get(path + "/download", headers=owner)
    assert response.content == original == file.read_bytes()
    assert response.headers["x-securescan-evidence-status"] == "REASSESSMENT_REQUIRED"
    assert "historical_" in response.headers["content-disposition"]
    artifact.expires_at = datetime.utcnow() - timedelta(seconds=1)
    db_session.commit()
    assert client.get(path + "/download", headers=owner).status_code == 404

def test_uploaded_repository_metadata_requires_owner(mock_queue):
    owner = {"X-Session-ID": str(uuid.uuid4())}
    stranger = {"X-Session-ID": str(uuid.uuid4())}
    uploaded = client.post("/api/v1/repositories/upload", headers=owner,
        files=[("files", ("hello.py", b"print('synthetic')", "text/plain"))])
    assert uploaded.status_code == 201
    repo_id = uploaded.json()["id"]
    assert client.get(f"/api/v1/repositories/{repo_id}", headers=owner).status_code == 200
    assert client.get(f"/api/v1/repositories/{repo_id}", headers=stranger).status_code == 403
    assert client.post("/api/v1/audits", headers=stranger, json={"repository_id": repo_id}).status_code == 403
