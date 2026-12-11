"""WP-01A controlled live verification against local Docker, Redis auth, PostgreSQL 16 backup/restore, and multi-worker containers."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

from scripts import backup_restore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command {cmd[:5]}... failed ({proc.returncode}): {proc.stderr.strip()[:500]}")
    return proc


def _wait_pg_ready(container_name: str, user: str = "securescan") -> None:
    for _ in range(40):
        res = _run(["docker", "exec", container_name, "pg_isready", "-U", user], check=False, timeout=10)
        if res.returncode == 0:
            return
        time.sleep(0.5)
    raise RuntimeError(f"PostgreSQL container {container_name} did not become ready.")


def _wait_redis_ready(container_name: str, password: str) -> None:
    for _ in range(30):
        res = _run(
            ["docker", "exec", container_name, "redis-cli", "-a", password, "ping"],
            check=False,
            timeout=10,
        )
        if res.returncode == 0 and "PONG" in res.stdout:
            return
        time.sleep(0.3)
    raise RuntimeError(f"Redis container {container_name} did not become ready.")


def verify_bwrap_functional_in_unprivileged_container() -> dict:
    """Confirm bwrap --version passes inside worker constraints while unprivileged namespace probe fails."""
    ver_cmd = [
        "docker", "run", "--rm",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=1000:1000",
        "securescan-012b-static:local",
        "bwrap", "--version",
    ]
    probe_cmd = [
        "docker", "run", "--rm",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=1000:1000",
        "securescan-012b-static:local",
        "bwrap", "--unshare-net", "--unshare-pid", "--ro-bind", "/", "/", "--dev", "/dev",
        "--proc", "/proc", "--tmpfs", "/tmp", "--chdir", "/", "true",
    ]
    ver_res = _run(ver_cmd, check=False, timeout=30)
    probe_res = _run(probe_cmd, check=False, timeout=30)
    assert ver_res.returncode == 0
    assert probe_res.returncode != 0, "Expected unprivileged bwrap namespace creation to fail under cap_drop=ALL"
    return {
        "version_exit_code": ver_res.returncode,
        "version_output": ver_res.stdout.strip(),
        "functional_probe_exit_code": probe_res.returncode,
        "functional_probe_error": (probe_res.stdout + probe_res.stderr).strip(),
        "bwrap_restricted_unprivileged": True,
    }


def verify_peer_safe_live_container_cleanup(tmp_dir: Path) -> dict:
    """Launch two benign sleep containers (peer active vs crashed stale) and prove reconcile preserves peer."""
    from app.execution.leases import LeaseManager
    from app.execution.scheduler import ExecutionScheduler, JobState
    from app.sandbox.docker import DockerSandbox
    from app.workers.supervisor import WorkerSupervisor

    sb = DockerSandbox(default_image="securescan-012b-static:local")
    assert sb.is_available(), "Local Docker daemon is required for live container test"

    sched = ExecutionScheduler(tmp_dir / "live_sched.db")
    leases = LeaseManager(sched)

    active_job = sched.enqueue(tenant_id="org-live", engine_id="test", idempotency_key="audit:live-peer")
    active_lease = leases.acquire_lease(active_job.job_id, worker_id="worker-peer", ttl_seconds=120.0)
    sched.transition(active_job.job_id, new_state=JobState.RUNNING, lease_id=active_lease.lease_id)

    dead_job = sched.enqueue(tenant_id="org-live", engine_id="test", idempotency_key="audit:live-dead", max_retries=1)
    dead_lease = leases.acquire_lease(dead_job.job_id, worker_id="worker-crashed", ttl_seconds=0.05)
    time.sleep(0.1)

    peer_name = f"securescan-wp01a-peer-{uuid.uuid4().hex[:6]}"
    stale_name = f"securescan-wp01a-stale-{uuid.uuid4().hex[:6]}"
    try:
        for cname, jid, wid, lid in (
            (peer_name, "live-peer", "worker-peer", active_lease.lease_id),
            (stale_name, "live-dead", "worker-crashed", dead_lease.lease_id),
        ):
            _run([
                "docker", "run", "-d", "--rm",
                "--name", cname,
                "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--label", "securescan.managed=true",
                "--label", f"securescan.job_id={jid}",
                "--label", f"securescan.worker_id={wid}",
                "--label", f"securescan.lease_id={lid}",
                "--label", "securescan.attempt=1",
                "securescan-012b-static:local", "sleep", "45",
            ])

        meta_before = {m["name"]: m for m in sb.list_managed_containers_with_metadata()}
        assert peer_name in meta_before and meta_before[peer_name]["lease_id"] == active_lease.lease_id
        assert stale_name in meta_before

        sup = WorkerSupervisor(worker_id="worker-restarting", scheduler_db_path=tmp_dir / "live_sched.db", sandbox=sb)
        summary = sup.reconcile_startup()

        meta_after = {m["name"] for m in sb.list_managed_containers_with_metadata()}
        assert stale_name in summary["removed_containers"]
        assert stale_name not in meta_after
        assert peer_name in meta_after, "Active peer container must survive peer supervisor startup reconciliation"
        return {
            "peer_preserved": True,
            "stale_removed": stale_name,
            "peer_name": peer_name,
            "labels_verified": meta_before[peer_name],
        }
    finally:
        sb.cleanup_container(peer_name)
        sb.cleanup_container(stale_name)


def verify_live_redis_heartbeat_and_auth() -> dict:
    """Start disposable authenticated Redis 7.4 container and verify heartbeat + auth fail-closed."""
    from app.core.config import settings
    from app.sandbox.docker import DockerSandbox
    from app.workers.supervisor import WorkerSupervisor
    from app.workers.worker_beacon import has_verified_isolated_worker

    redis_pw = "wp01a_live_redis_pw_check"
    port = _free_port()
    cname = f"securescan-wp01a-redis-{uuid.uuid4().hex[:6]}"
    orig_redis_url = settings.REDIS_URL
    orig_exec_enabled = settings.EXECUTION_ENABLED
    try:
        settings.EXECUTION_ENABLED = True
        _run([
            "docker", "run", "-d", "--rm",
            "--name", cname,
            "-p", f"127.0.0.1:{port}:6379",
            "redis:7.4.1-alpine",
            "redis-server", "--requirepass", redis_pw,
        ])
        _wait_redis_ready(cname, redis_pw)

        # Unauthenticated Redis URL must fail
        settings.REDIS_URL = f"redis://127.0.0.1:{port}/0"
        unauth_ok, _ = has_verified_isolated_worker()
        assert unauth_ok is False

        # Authenticated Redis heartbeat lifecycle
        auth_url = f"redis://:{redis_pw}@127.0.0.1:{port}/0"
        settings.REDIS_URL = auth_url
        sb = DockerSandbox(default_image="securescan-012b-static:local")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            sup = WorkerSupervisor(worker_id="wp01a-live-w", scheduler_db_path=Path(td) / "s.db", sandbox=sb)
            assert sup.publish_heartbeat(active_jobs=0) is True
            ok_live, reason_live = has_verified_isolated_worker()
            assert ok_live is True, f"Expected verified heartbeat, got: {reason_live}"
            sup.shutdown()
            ok_after, _ = has_verified_isolated_worker()
            assert ok_after is False, "Heartbeat must clear immediately upon worker shutdown"
        return {"redis_auth_enforced": True, "heartbeat_live_and_cleared": True}
    finally:
        settings.REDIS_URL = orig_redis_url
        settings.EXECUTION_ENABLED = orig_exec_enabled
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)


def verify_live_pg16_backup_and_disposable_restore(tmp_dir: Path) -> dict:
    """Start PG16 primary + disposable PG16 restore target, run migrations, seed records, backup, restore, verify hashes."""
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text

    pw = "wp01a_live_pg_pw"
    db_name = "securescan_wp01a"
    port_src = _free_port()
    port_dst = _free_port()
    pg_src = f"securescan-wp01a-pg-src-{uuid.uuid4().hex[:6]}"
    pg_dst = f"securescan-wp01a-pg-dst-{uuid.uuid4().hex[:6]}"

    src_url = f"postgresql://securescan:{pw}@127.0.0.1:{port_src}/{db_name}"
    dst_url = f"postgresql://securescan:{pw}@127.0.0.1:{port_dst}/{db_name}"
    src_sa_url = f"postgresql+psycopg2://securescan:{pw}@127.0.0.1:{port_src}/{db_name}"
    dst_sa_url = f"postgresql+psycopg2://securescan:{pw}@127.0.0.1:{port_dst}/{db_name}"

    try:
        for cname, port in ((pg_src, port_src), (pg_dst, port_dst)):
            _run([
                "docker", "run", "-d", "--rm",
                "--name", cname,
                "-e", "POSTGRES_USER=securescan",
                "-e", f"POSTGRES_PASSWORD={pw}",
                "-e", f"POSTGRES_DB={db_name}",
                "-p", f"127.0.0.1:{port}:5432",
                "postgres:16.6-alpine",
            ])
        _wait_pg_ready(pg_src)
        _wait_pg_ready(pg_dst)

        alembic_cfg = Config(str(ROOT / "backend" / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
        orig_db_env = os.environ.get("DATABASE_URL")
        try:
            os.environ["DATABASE_URL"] = src_sa_url
            alembic_cfg.set_main_option("sqlalchemy.url", src_sa_url)
            command.upgrade(alembic_cfg, "head")
        finally:
            if orig_db_env is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = orig_db_env

        ev_dir = tmp_dir / "src_evidence"
        rp_dir = tmp_dir / "src_reports"
        ev_file = ev_dir / "orgs" / "org-1" / "projects" / "proj-1" / "audits" / "aud-1" / "execution_receipt.json"
        rp_file = rp_dir / "orgs" / "org-1" / "projects" / "proj-1" / "audits" / "aud-1" / "report.md"
        ev_file.parent.mkdir(parents=True, exist_ok=True)
        rp_file.parent.mkdir(parents=True, exist_ok=True)
        ev_file.write_text(json.dumps({"audit_id": "aud-1", "verified": True}), encoding="utf-8")
        rp_file.write_text("# Verified Report\n\naud-1\n", encoding="utf-8")
        ev_hash = hashlib.sha256(ev_file.read_bytes()).hexdigest()
        rp_hash = hashlib.sha256(rp_file.read_bytes()).hexdigest()

        from sqlalchemy.orm import sessionmaker
        from app.models.models import AuditModel, RepositoryModel
        from app.models.platform import OrganizationModel, ProjectModel, UserModel

        src_eng = create_engine(src_sa_url)
        SrcSession = sessionmaker(bind=src_eng)
        with SrcSession() as db:
            db.add(UserModel(id="u-1", status="ACTIVE", display_name="WP01A Verifier", email="wp01a@example.com", email_verified=True))
            db.flush()
            db.add(OrganizationModel(id="org-1", name="WP01A Org", slug="wp01a-org", status="ACTIVE", created_by_user_id="u-1"))
            db.flush()
            db.add(ProjectModel(id="proj-1", organization_id="org-1", name="WP01A Proj", slug="wp01a-proj", status="ACTIVE"))
            db.flush()
            db.add(RepositoryModel(id="repo-1", organization_id="org-1", project_id="proj-1", github_owner="owner", github_repo="repo", canonical_url="https://github.com/owner/repo", default_branch="main"))
            db.flush()
            db.add(AuditModel(id="aud-1", organization_id="org-1", project_id="proj-1", repository_id="repo-1", session_id="sess-1", scopes=["SAST"], status="COMPLETED", current_stage="COMPLETED"))
            db.commit()
        src_eng.dispose()

        backup_dir = tmp_dir / "backup_pkg"
        manifest_path = backup_restore.backup(
            output_dir=backup_dir,
            database_url=src_url,
            evidence_dir=ev_dir,
            reports_dir=rp_dir,
        )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["artifacts"]["database"]["kind"] == "postgresql"

        dst_ev = tmp_dir / "dst_evidence"
        dst_rp = tmp_dir / "dst_reports"
        restore_summary = backup_restore.restore(
            backup_dir=backup_dir,
            database_url=dst_url,
            evidence_dir=dst_ev,
            reports_dir=dst_rp,
        )
        assert restore_summary["database_restored"] is True

        dst_eng = create_engine(dst_sa_url)
        with dst_eng.begin() as conn:
            cnt = conn.execute(text("SELECT count(*) FROM audits WHERE id = 'aud-1' AND organization_id = 'org-1' AND status = 'COMPLETED'")).scalar()
        dst_eng.dispose()
        assert cnt == 1

        restored_ev_hash = hashlib.sha256((dst_ev / "orgs/org-1/projects/proj-1/audits/aud-1/execution_receipt.json").read_bytes()).hexdigest()
        restored_rp_hash = hashlib.sha256((dst_rp / "orgs/org-1/projects/proj-1/audits/aud-1/report.md").read_bytes()).hexdigest()
        assert restored_ev_hash == ev_hash
        assert restored_rp_hash == rp_hash

        return {
            "postgresql_version": "16.6-alpine",
            "alembic_upgraded": True,
            "restored_audit_count": int(cnt),
            "evidence_sha256_verified": ev_hash,
            "report_sha256_verified": rp_hash,
        }
    finally:
        subprocess.run(["docker", "rm", "-f", pg_src], capture_output=True)
        subprocess.run(["docker", "rm", "-f", pg_dst], capture_output=True)


def main() -> int:
    results: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="wp01a-live-", ignore_cleanup_errors=True) as td:
        tmp_dir = Path(td)
        results["bwrap_unprivileged_check"] = verify_bwrap_functional_in_unprivileged_container()
        results["peer_safe_container_cleanup"] = verify_peer_safe_live_container_cleanup(tmp_dir)
        results["redis_auth_and_heartbeat"] = verify_live_redis_heartbeat_and_auth()
        results["pg16_backup_and_restore"] = verify_live_pg16_backup_and_disposable_restore(tmp_dir)
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
