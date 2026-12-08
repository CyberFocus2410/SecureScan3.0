"""WO-03 Security Tests: Sandbox escape, archive hostility, SSRF, quotas, leases, and teardown."""
from __future__ import annotations

import io
import os
from pathlib import Path
import shutil
import socket
import tempfile
import time
import zipfile

import pytest

from app.core.errors import RepoTooLargeError, SecureScanException
from app.core.safe_fetch import is_safe_url
from app.execution.credentials import LocalDevScopedCredentialProvider
from app.execution.engine_registry import EngineRegistry, EngineState
from app.execution.leases import LeaseConflictError, LeaseManager
from app.execution.quotas import QuotaExceededExecutionError, TenantQuotaManager, TenantQuotaPolicy
from app.execution.receipts import TeardownLedger
from app.execution.runner import IsolatedExecutionRunner
from app.execution.scheduler import ExecutionScheduler, JobState
from app.sandbox.docker import DockerSandbox
from app.services import repo_upload


pytestmark = pytest.mark.sandbox_escape


def _build_zip_bytes(entries: list[tuple[str, bytes, int | None]]) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, data)
    buf.seek(0)
    return buf


def _make_active_registry(tmp_path: Path, engine_id: str = "E01") -> EngineRegistry:
    reg_path = tmp_path / "registry.json"
    shutil.copyfile(EngineRegistry().path, reg_path)
    loaded = EngineRegistry(reg_path)
    loaded.set_state(engine_id, EngineState.ACTIVE)
    return loaded


def test_archive_rejects_zip_slip_traversal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repo_upload, "require_static_execution", lambda: None)
    z = _build_zip_bytes([("../../etc/passwd", b"root:x:0:0:", None)])
    with pytest.raises(SecureScanException, match="Path traversal"):
        repo_upload.extract_zip_safely(z, tmp_path / "out")


def test_archive_rejects_symlink_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repo_upload, "require_static_execution", lambda: None)
    z = _build_zip_bytes([("evil_link", b"/etc/passwd", 0o120777)])
    with pytest.raises(SecureScanException, match="Symlink"):
        repo_upload.extract_zip_safely(z, tmp_path / "out")


def test_archive_rejects_special_file_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repo_upload, "require_static_execution", lambda: None)
    # FIFO (0o010644)
    z = _build_zip_bytes([("evil_fifo", b"", 0o010644)])
    with pytest.raises(SecureScanException, match="Special file"):
        repo_upload.extract_zip_safely(z, tmp_path / "out")


def test_archive_rejects_decompression_bomb(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repo_upload, "require_static_execution", lambda: None)
    # 2MB of zeros compresses to ~2KB (> 100x ratio and > 1MB)
    z = _build_zip_bytes([("bomb.txt", b"0" * 2_000_000, None)])
    with pytest.raises(RepoTooLargeError, match="Decompression bomb"):
        repo_upload.extract_zip_safely(z, tmp_path / "out")


def test_ssrf_and_dns_rebinding_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad_url in [
        "http://127.0.0.1:8000/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/",
        "http://0x7f000001/",
        "http://2130706433/",
        "file:///etc/passwd",
        "http://internal.gov.in/",
    ]:
        ok, _ = is_safe_url(bad_url)
        assert not ok, f"Expected SSRF block for {bad_url}"

    # Simulate DNS rebinding: public hostname resolves to private IP
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    ok, reason = is_safe_url("https://rebind.attacker.example/hook")
    assert not ok
    assert "private" in reason.lower() or "blocked" in reason.lower()


def test_docker_sandbox_isolation_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sandbox = DockerSandbox()
    if not sandbox.is_available():
        pytest.skip("Docker daemon unavailable")

    src = tmp_path / "src"
    src.mkdir()
    (src / "hello.py").write_text("print('ok')", encoding="utf-8")

    # 1. Read-only rootfs blocks writes to /
    ec_ro, _, _, _ = sandbox.execute(
        cmd=["python", "-c", "open('/tmp_root_test', 'w').write('x')"],
        worktree_dir=src,
        image="python:3.11-slim",
        timeout_seconds=15,
    )
    assert ec_ro != 0

    # 2. --network=none blocks outbound sockets
    ec_net, _, _, _ = sandbox.execute(
        cmd=[
            "python",
            "-c",
            "import socket; s=socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 80))",
        ],
        worktree_dir=src,
        image="python:3.11-slim",
        timeout_seconds=15,
    )
    assert ec_net != 0

    # 3. Host secrets in parent environment do NOT leak into container
    monkeypatch.setenv("SECURESCAN_HOST_SECRET_TOKEN", "super-secret-value-123")
    ec_env, out_env, _, _ = sandbox.execute(
        cmd=["python", "-c", "import os; print(os.environ.get('SECURESCAN_HOST_SECRET_TOKEN', 'MISSING'))"],
        worktree_dir=src,
        image="python:3.11-slim",
        timeout_seconds=15,
    )
    assert ec_env == 0
    assert "MISSING" in out_env
    assert "super-secret-value-123" not in out_env

    # 4. --pids-limit stops fork bomb without hanging host
    ec_fork, _, _, _ = sandbox.execute(
        cmd=[
            "python",
            "-c",
            "import os\nfor _ in range(100):\n try:\n  if os.fork()==0: import time; time.sleep(1)\n except OSError:\n  raise SystemExit(42)",
        ],
        worktree_dir=src,
        image="python:3.11-slim",
        limits_override={"pids": 16},
        timeout_seconds=15,
    )
    assert ec_fork != 0


def test_isolated_runner_teardown_and_cross_tenant_isolation(tmp_path: Path) -> None:
    sandbox = DockerSandbox()
    if not sandbox.is_available():
        pytest.skip("Docker daemon unavailable")

    reg = _make_active_registry(tmp_path, "E01")
    runner = IsolatedExecutionRunner(work_root=tmp_path / "work", registry=reg, sandbox=sandbox)

    src_a = tmp_path / "tenant_a_repo"
    src_a.mkdir()
    (src_a / "secret_a.txt").write_text("TENANT_A_CONFIDENTIAL", encoding="utf-8")

    src_b = tmp_path / "tenant_b_repo"
    src_b.mkdir()
    (src_b / "check.py").write_text(
        "import os; print('VISIBLE' if os.path.exists('/repo/secret_a.txt') else 'ISOLATED')",
        encoding="utf-8",
    )

    res_a = runner.run_isolated(
        tenant_id="org-alpha",
        engine_id="E01",
        source_dir=src_a,
        command_args=["python", "-c", "print('ran alpha')"],
        idempotency_key="alpha-1",
    )
    assert res_a.state == JobState.COMPLETED
    assert res_a.teardown.cleanup_verified is True
    assert not Path(res_a.teardown.staging_dir).exists()

    res_b = runner.run_isolated(
        tenant_id="org-beta",
        engine_id="E01",
        source_dir=src_b,
        command_args=["python", "/repo/check.py"],
        idempotency_key="beta-1",
    )
    assert res_b.state == JobState.COMPLETED
    assert "ISOLATED" in res_b.stdout
    assert "VISIBLE" not in res_b.stdout
    assert runner.teardown_ledger.verify_chain() is True


def test_scheduler_idempotency_lease_fencing_and_cancellation(tmp_path: Path) -> None:
    sched = ExecutionScheduler(tmp_path / "sched.db")
    j1 = sched.enqueue(tenant_id="org-1", engine_id="E01", idempotency_key="same-key")
    j2 = sched.enqueue(tenant_id="org-1", engine_id="E01", idempotency_key="same-key")
    assert j1.job_id == j2.job_id

    leases = LeaseManager(sched)
    lease_1 = leases.acquire_lease(j1.job_id, worker_id="worker-a", ttl_seconds=0.05)
    assert leases.validate_fence(j1.job_id, lease_1.lease_id)

    # Active lease prevents second worker takeover
    with pytest.raises(LeaseConflictError):
        leases.acquire_lease(j1.job_id, worker_id="worker-b", ttl_seconds=10.0)

    # After expiry, reaper marks stale lease and worker-b takes over; worker-a's fence is invalidated
    time.sleep(0.08)
    reaped = leases.reap_stale_leases()
    assert j1.job_id in reaped
    lease_2 = leases.acquire_lease(j1.job_id, worker_id="worker-b", ttl_seconds=10.0)
    assert not leases.validate_fence(j1.job_id, lease_1.lease_id)
    assert leases.validate_fence(j1.job_id, lease_2.lease_id)

    # Cross-tenant cancellation is denied
    assert sched.cancel_job(j1.job_id, tenant_id="org-other") is None
    cancelled = sched.cancel_job(j1.job_id, tenant_id="org-1")
    assert cancelled is not None and cancelled.cancel_requested is True
    final_job = sched.retry_if_eligible(j1.job_id, error_message="cancelled")
    assert final_job.state == JobState.CANCELLED


def test_quota_exhaustion_and_scoped_credential_revocation(tmp_path: Path) -> None:
    qm = TenantQuotaManager(TenantQuotaPolicy(max_concurrent_jobs=1, max_jobs_per_hour=2))
    qm.acquire("org-q", "job-1")
    with pytest.raises(QuotaExceededExecutionError, match="concurrent"):
        qm.acquire("org-q", "job-2")
    qm.release("org-q", "job-1")

    qm.acquire("org-q", "job-2")
    qm.release("org-q", "job-2")
    with pytest.raises(QuotaExceededExecutionError, match="hourly"):
        qm.acquire("org-q", "job-3")

    creds = LocalDevScopedCredentialProvider()
    tok = creds.issue(tenant_id="org-q", job_id="job-1", scopes=("engine:E01:read",), ttl_seconds=30)
    assert creds.verify(tok.token, expected_tenant_id="org-q", expected_job_id="job-1", required_scope="engine:E01:read")
    assert not creds.verify(tok.token, expected_tenant_id="org-other", expected_job_id="job-1", required_scope="engine:E01:read")
    creds.revoke_job_credentials("job-1")
    assert not creds.verify(tok.token, expected_tenant_id="org-q", expected_job_id="job-1", required_scope="engine:E01:read")


def test_teardown_ledger_detects_tampering(tmp_path: Path) -> None:
    ledger_path = tmp_path / "teardown.jsonl"
    ledger = TeardownLedger(ledger_path)
    ledger.append(job_id="j1", tenant_id="t1", staging_dir="/tmp/s1", container_name="c1", cleanup_verified=True)
    ledger.append(job_id="j2", tenant_id="t1", staging_dir="/tmp/s2", container_name="c2", cleanup_verified=True)
    assert ledger.verify_chain() is True

    raw = ledger_path.read_text(encoding="utf-8")
    ledger_path.write_text(raw.replace('"c1"', '"tampered"'), encoding="utf-8")
    assert ledger.verify_chain() is False
