"""WP-01 unit tests for production fail-closed gates, isolation flags, storage containment, and lifecycle hardening."""
from __future__ import annotations

import io
import json
import subprocess
import time
import zipfile
from pathlib import Path

import pytest

from app.core.assessment_execution import active_isolation_backend, execution_capabilities
from app.core.config import Settings, validate_production_settings
from app.core.storage_paths import (
    audit_worktree_dir,
    evidence_audit_dir,
    report_audit_dir,
    resolve_existing_upload_dir,
    upload_staging_dir,
)
from app.execution.leases import LeaseConflictError, LeaseManager
from app.execution.quotas import QuotaExceededExecutionError, TenantQuotaManager, TenantQuotaPolicy
from app.execution.scheduler import ExecutionScheduler, JobState
from app.sandbox import get_sandbox_engine
from app.sandbox.base import SandboxUnavailableError
from app.sandbox.bubblewrap import BubblewrapSandbox
from app.sandbox.docker import DockerSandbox
from app.services.repo_upload import extract_zip_safely
from app.core.errors import RepoTooLargeError, SecureScanException
from app.workers.supervisor import WorkerSupervisor
from scripts.backup_restore import backup as wp01_backup, restore as wp01_restore


def test_production_denied_when_isolation_unavailable(monkeypatch) -> None:
    from app.core import config as cfg_mod

    monkeypatch.setattr(cfg_mod.settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(cfg_mod.settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(cfg_mod.settings, "SANDBOX_ALLOW_HOSTED_SUBPROCESS", False)
    monkeypatch.setattr(cfg_mod.settings, "SANDBOX_BACKEND", "auto")
    monkeypatch.setattr(cfg_mod.settings, "SECURESCAN_PROCESS_ROLE", "worker")
    monkeypatch.setattr("app.sandbox.docker.DockerSandbox.is_available", lambda self: False)
    monkeypatch.setattr("app.sandbox.bubblewrap.BubblewrapSandbox.is_available", lambda self: False)

    caps = execution_capabilities()
    assert caps == {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}
    assert active_isolation_backend() is None
    with pytest.raises(SandboxUnavailableError):
        get_sandbox_engine()


def test_hosted_fallback_rejected_in_production_across_config_and_sandbox(monkeypatch) -> None:
    from app.core import config as cfg_mod

    bad_cfg = Settings(
        ENVIRONMENT="production",
        EXECUTION_ENABLED=True,
        SANDBOX_ALLOW_HOSTED_SUBPROCESS=True,
        SANDBOX_BACKEND="hosted-container",
        DEBUG=True,
        OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=True,
        REDIS_URL="",
    )
    violations = validate_production_settings(bad_cfg)
    assert any("SANDBOX_ALLOW_HOSTED_SUBPROCESS" in v for v in violations)
    assert any("SANDBOX_BACKEND" in v for v in violations)
    assert any("DEBUG" in v for v in violations)
    assert any("OIDC_ALLOW_INSECURE_HTTP_LOCALHOST" in v for v in violations)
    assert any("REDIS_URL" in v for v in violations)

    monkeypatch.setattr(cfg_mod.settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(cfg_mod.settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(cfg_mod.settings, "SANDBOX_ALLOW_HOSTED_SUBPROCESS", True)
    monkeypatch.setattr(cfg_mod.settings, "SANDBOX_BACKEND", "docker")

    caps = execution_capabilities(require_local_sandbox=True)
    assert caps["static"] == "UNAVAILABLE"
    with pytest.raises(SandboxUnavailableError):
        get_sandbox_engine()


def test_scanner_container_enforces_readonly_network_none_and_noexec_tmpfs(tmp_path: Path) -> None:
    docker = DockerSandbox(default_image="securescan-012b-static:local")
    cmd = docker.build_container_cmd(
        ["semgrep", "--version"],
        tmp_path,
        limits_override={"job_id": "audit-123"},
    )
    assert "--read-only" in cmd
    assert "--network=none" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--user=1000:1000" in cmd
    assert "--ulimit" in cmd and "nofile=1024:1024" in cmd
    assert "securescan.managed=true" in cmd
    assert "securescan.job_id=audit-123" in cmd
    assert f"{tmp_path.resolve()}:/repo:ro" in cmd
    assert any("--tmpfs" == cmd[i] and "noexec,nosuid" in cmd[i + 1] for i in range(len(cmd) - 1))

    with pytest.raises(ValueError, match="Prohibited sandbox container network mode"):
        docker.build_container_cmd(["id"], tmp_path, limits_override={"network": "host"})

    bwrap = BubblewrapSandbox()
    bcmd = bwrap.build_bwrap_cmd(["bandit", "-r", "/repo"], tmp_path)
    assert "--die-with-parent" in bcmd
    assert "--new-session" in bcmd
    assert "--unshare-net" in bcmd


def test_docker_sandbox_timeout_triggers_forced_container_cleanup(monkeypatch, tmp_path: Path) -> None:
    docker = DockerSandbox(default_image="securescan-012b-static:local")
    docker._binary = "docker"
    cleaned: list[str] = []

    def _fake_run(cmd, **_kwargs):
        if cmd[:3] == ["docker", "rm", "-f"]:
            cleaned.append(cmd[3])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=1)

    monkeypatch.setattr(subprocess, "run", _fake_run)
    code, _out, err, _dur = docker.execute(
        ["sleep", "30"],
        tmp_path,
        timeout_seconds=1,
        container_name="securescan-job-timeoutcheck",
    )
    assert code == -1
    assert "timed out" in err.lower()
    assert cleaned == ["securescan-job-timeoutcheck"]


def test_expired_lease_reaping_and_fencing_rejection(tmp_path: Path) -> None:
    sched = ExecutionScheduler(tmp_path / "scheduler.db")
    leases = LeaseManager(sched)
    job = sched.enqueue(tenant_id="org-1", engine_id="semgrep", idempotency_key="k1", max_retries=2)
    lease = leases.acquire_lease(job.job_id, worker_id="worker-1", ttl_seconds=0.35)
    assert leases.validate_fence(job.job_id, lease.lease_id) is True

    time.sleep(0.45)
    assert leases.validate_fence(job.job_id, lease.lease_id) is False
    with pytest.raises(LeaseConflictError):
        leases.renew_lease(lease)

    reaped = leases.reap_stale_leases()
    assert job.job_id in reaped
    requeued = sched.get_job(job.job_id)
    assert requeued is not None and requeued.state == JobState.QUEUED


def test_worker_supervisor_restart_recovery_reaps_stale_leases_and_orphans(monkeypatch, tmp_path: Path) -> None:
    sb = DockerSandbox(default_image="securescan-012b-static:local")
    sb._binary = "docker"
    removed: list[str] = []
    monkeypatch.setattr(sb, "list_managed_containers", lambda: ["securescan-job-stale1", "securescan-job-stale2"])
    monkeypatch.setattr(sb, "cleanup_container", lambda name: removed.append(name) or True)

    sup = WorkerSupervisor(worker_id="sup-test", scheduler_db_path=tmp_path / "sched.db", sandbox=sb)
    job = sup.scheduler.enqueue(tenant_id="org-1", engine_id="audit_pipeline", idempotency_key="crash-1", max_retries=1)
    sup.lease_manager.acquire_lease(job.job_id, worker_id="dead-worker", ttl_seconds=0.01)
    time.sleep(0.03)

    summary = sup.reconcile_startup()
    assert job.job_id in summary["reaped_leases"]
    assert summary["removed_containers"] == ["securescan-job-stale1", "securescan-job-stale2"]
    assert removed == ["securescan-job-stale1", "securescan-job-stale2"]


def test_tenant_quota_concurrency_and_hourly_enforcement() -> None:
    qm = TenantQuotaManager()
    pol = TenantQuotaPolicy(max_concurrent_jobs=1, max_jobs_per_hour=2)
    qm.acquire("tenant-a", "j1", policy=pol)
    with pytest.raises(QuotaExceededExecutionError):
        qm.acquire("tenant-a", "j2", policy=pol)
    qm.acquire("tenant-b", "j-other", policy=pol)
    qm.release("tenant-a", "j1")

    qm.acquire("tenant-a", "j2", policy=pol)
    qm.release("tenant-a", "j2")
    with pytest.raises(QuotaExceededExecutionError):
        qm.acquire("tenant-a", "j3", policy=pol)


def test_tenant_storage_paths_isolate_tenants_and_block_traversal(tmp_path: Path) -> None:
    up_a = upload_staging_dir("repo-1", organization_id="orgA", project_id="proj1", base_dir=tmp_path)
    up_b = upload_staging_dir("repo-1", organization_id="orgB", project_id="proj1", base_dir=tmp_path)
    assert up_a != up_b
    assert "org_orgA__proj_proj1" in str(up_a)
    assert "org_orgB__proj_proj1" in str(up_b)

    up_a.mkdir(parents=True)
    assert resolve_existing_upload_dir("repo-1", organization_id="orgA", project_id="proj1", base_dir=tmp_path) == up_a
    assert resolve_existing_upload_dir("repo-1", organization_id="orgB", project_id="proj1", base_dir=tmp_path) is None

    ev_a = evidence_audit_dir("aud-1", organization_id="orgA", project_id="proj1", base_dir=tmp_path)
    rp_a = report_audit_dir("aud-1", organization_id="orgA", project_id="proj1", base_dir=tmp_path)
    wt_a = audit_worktree_dir("aud-1", organization_id="orgA", project_id="proj1", base_dir=tmp_path)
    assert ev_a.is_relative_to(tmp_path.resolve())
    assert rp_a.is_relative_to(tmp_path.resolve())
    assert wt_a.is_relative_to(tmp_path.resolve())

    with pytest.raises(ValueError):
        upload_staging_dir("../etc", organization_id="orgA", project_id="proj1", base_dir=tmp_path)
    with pytest.raises(ValueError):
        evidence_audit_dir("aud-1", organization_id="../orgA", project_id="proj1", base_dir=tmp_path)


def test_zip_ingestion_rejects_zip_slip_symlinks_special_files_and_bombs(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr("app.services.repo_upload.require_static_execution", lambda: None)

    def _zip_from_info(setup_fn) -> io.BytesIO:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            setup_fn(zf)
        buf.seek(0)
        return buf

    # Zip-slip path traversal
    with pytest.raises(SecureScanException):
        extract_zip_safely(_zip_from_info(lambda zf: zf.writestr("../../evil.py", "x=1")), tmp_path / "z1")

    # Symlink entry inside zip (0o120000)
    def _add_symlink(zf: zipfile.ZipFile) -> None:
        zi = zipfile.ZipInfo("link_to_etc")
        zi.create_system = 3
        zi.external_attr = (0o120777 << 16)
        zf.writestr(zi, "/etc/passwd")

    with pytest.raises(SecureScanException):
        extract_zip_safely(_zip_from_info(_add_symlink), tmp_path / "z2")

    # FIFO/special device node (0o010000)
    def _add_fifo(zf: zipfile.ZipFile) -> None:
        zi = zipfile.ZipInfo("pipe_entry")
        zi.create_system = 3
        zi.external_attr = (0o010600 << 16)
        zf.writestr(zi, "")

    with pytest.raises(SecureScanException):
        extract_zip_safely(_zip_from_info(_add_fifo), tmp_path / "z3")

    # Compression bomb ratio / size check via ZipInfo header
    def _add_bomb(zf: zipfile.ZipFile) -> None:
        zf.writestr("huge.txt", b"A" * 1_500_000, compress_type=zipfile.ZIP_DEFLATED)

    with pytest.raises(RepoTooLargeError):
        extract_zip_safely(_zip_from_info(_add_bomb), tmp_path / "z4")


def test_sqlite_backup_and_restore_preserves_db_evidence_and_reports(tmp_path: Path) -> None:
    import sqlite3

    db_file = tmp_path / "src.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE sample (id TEXT PRIMARY KEY, val TEXT)")
    conn.execute("INSERT INTO sample VALUES ('r1', 'evidence-ok')")
    conn.commit()
    conn.close()

    ev_src = tmp_path / "evidence_src"
    (ev_src / "org_1" / "aud_1").mkdir(parents=True)
    (ev_src / "org_1" / "aud_1" / "execution_receipt.json").write_text('{"job_id":"j1"}', encoding="utf-8")

    rp_src = tmp_path / "reports_src"
    (rp_src / "org_1" / "aud_1").mkdir(parents=True)
    (rp_src / "org_1" / "aud_1" / "report.json").write_text('{"score": 95}', encoding="utf-8")

    bdir = tmp_path / "backup"
    manifest_path = wp01_backup(
        output_dir=bdir,
        database_url=f"sqlite:///{db_file.as_posix()}",
        evidence_dir=ev_src,
        reports_dir=rp_src,
    )
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "wp01-backup-v1"

    db_restored = tmp_path / "restored.db"
    ev_restored = tmp_path / "evidence_restored"
    rp_restored = tmp_path / "reports_restored"
    res = wp01_restore(
        backup_dir=bdir,
        database_url=f"sqlite:///{db_restored.as_posix()}",
        evidence_dir=ev_restored,
        reports_dir=rp_restored,
    )
    assert res["database_restored"] is True
    assert (ev_restored / "org_1" / "aud_1" / "execution_receipt.json").exists()
    assert (rp_restored / "org_1" / "aud_1" / "report.json").exists()

    chk = sqlite3.connect(str(db_restored))
    row = chk.execute("SELECT val FROM sample WHERE id='r1'").fetchone()
    chk.close()
    assert row == ("evidence-ok",)


def test_receipts_scheduler_and_errors_redact_raw_secrets(tmp_path: Path) -> None:
    from app.core.security import redact_text

    raw_secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"
    raw_aws = "AKIAIOSFODNN7EXAMPLE"
    redacted = redact_text(f"clone failed for token={raw_secret} aws={raw_aws}")
    assert raw_secret not in redacted
    assert raw_aws not in redacted
    assert "[REDACTED:" in redacted

    sched = ExecutionScheduler(tmp_path / "sched_redact.db")
    job = sched.enqueue(tenant_id="org-1", engine_id="semgrep", idempotency_key="redact-1")
    lease = LeaseManager(sched).acquire_lease(job.job_id, worker_id="w1", ttl_seconds=10.0)
    updated = sched.transition(job.job_id, new_state=JobState.FAILED, lease_id=lease.lease_id, error_message=redacted)
    assert raw_secret not in (updated.error_message or "")
    assert raw_aws not in (updated.error_message or "")
