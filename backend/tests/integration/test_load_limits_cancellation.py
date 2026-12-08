"""Integration tests for WO-10 real loopback HTTP fixture bounded load, cancellation, and resilience."""
from __future__ import annotations

import json
import shutil
import socket
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator

import pytest

from app.core.security import assert_no_raw_secret
from app.evidence.correlator import check_provenance_coverage
from app.evidence.schemas import EvidenceState
from app.execution.engine_registry import EngineRegistry, EngineState
from app.scanners.perf_resilience import (
    ApprovedTrafficLimits,
    K6Adapter,
    LoadLimitExceededError,
    LoadTestSpec,
    LocustAdapter,
    ResiliencePolicyConfig,
    ResilienceRecoveryAdapter,
)

pytestmark = pytest.mark.perf_resilience

SYNTHETIC_SECRET_AWS = "AKIAIOSFODNN7EXAMPLE9999"
SYNTHETIC_SECRET_GH = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _ctx() -> dict[str, str]:
    return {
        "organization_id": "org-wo10-int",
        "project_id": "proj-wo10-int",
        "scan_id": "scan-wo10-int",
        "asset_id": "asset-wo10-int",
        "repo_revision": "cafebabe5678",
    }


def _active_registry(tmp_path: Path, engine_id: str) -> EngineRegistry:
    reg_copy = tmp_path / f"registry_{engine_id}.json"
    shutil.copyfile(EngineRegistry().path, reg_copy)
    reg = EngineRegistry(reg_copy)
    reg.set_state(engine_id, EngineState.ACTIVE)
    return reg


@contextmanager
def _loopback_server(handler_cls: type[BaseHTTPRequestHandler]) -> Iterator[tuple[str, int]]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        orig_connect = socket.socket.connect
        orig_getaddrinfo = socket.getaddrinfo
        orig_create_connection = socket.create_connection
        rbr = sys.modules.get(getattr(orig_getaddrinfo, "__module__", "")) or sys.modules.get("__main__")
        if rbr is not None and hasattr(rbr, "original_connect") and orig_connect is not rbr.original_connect:
            def _allow_this_loopback(sock, address):
                if isinstance(address, tuple) and len(address) >= 2 and address[0] in ("127.0.0.1", "::1") and int(address[1]) == port:
                    return rbr.original_connect(sock, address)
                return orig_connect(sock, address)

            def _allow_this_getaddrinfo(addr_host, addr_port, *args, **kwargs):
                h_str = addr_host.decode("ascii", errors="ignore") if isinstance(addr_host, bytes) else addr_host
                if h_str in ("127.0.0.1", "::1") and (addr_port is None or str(addr_port) == str(port)):
                    family = socket.AF_INET6 if h_str == "::1" else socket.AF_INET
                    p_out = port if addr_port is None else int(addr_port)
                    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (h_str, p_out))]
                return orig_getaddrinfo(addr_host, addr_port, *args, **kwargs)

            def _allow_this_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
                addr_host, addr_port = address[0], int(address[1])
                if addr_host in ("127.0.0.1", "::1") and addr_port == port:
                    family = socket.AF_INET6 if addr_host == "::1" else socket.AF_INET
                    sock = socket.socket(family, socket.SOCK_STREAM)
                    if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                        sock.settimeout(timeout)
                    if source_address:
                        sock.bind(source_address)
                    rbr.original_connect(sock, (addr_host, addr_port))
                    return sock
                return orig_create_connection(address, timeout=timeout, source_address=source_address)

            socket.socket.connect = _allow_this_loopback  # type: ignore[method-assign]
            socket.getaddrinfo = _allow_this_getaddrinfo  # type: ignore[assignment]
            socket.create_connection = _allow_this_create_connection  # type: ignore[assignment]
        try:
            yield f"http://{host}:{port}", port
        finally:
            socket.socket.connect = orig_connect  # type: ignore[method-assign]
            socket.getaddrinfo = orig_getaddrinfo  # type: ignore[assignment]
            socket.create_connection = orig_create_connection  # type: ignore[assignment]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_real_loopback_bounded_load_execution_and_refusal_gates(tmp_path: Path) -> None:
    lock = threading.Lock()
    state = {"count": 0, "paths": []}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            with lock:
                state["count"] += 1
                state["paths"].append(self.path)
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    active_reg = _active_registry(tmp_path, "E17")
    adapter = K6Adapter()

    with _loopback_server(_Handler) as (base_url, _):
        target_url = f"{base_url}/api/ping"

        # 1. Refused when allow_loopback_fixture=False -> zero requests hit server
        refused_ssrf = adapter.execute_canonical(
            spec=LoadTestSpec(target_url=target_url, target_rps=10.0, vus=2, duration_seconds=0.3),
            approved_limits=ApprovedTrafficLimits(max_rps=20.0, max_vus=4, max_duration_seconds=2.0, max_total_requests=20),
            target_verified=True,
            consent_recorded=True,
            registry=active_reg,
            allow_loopback_fixture=False,
            **_ctx(),
        )
        assert refused_ssrf.evidence_state == EvidenceState.NOT_VERIFIED
        assert state["count"] == 0

        # 2. Refused when requested RPS/VUs exceed approved limits -> zero requests hit server
        with pytest.raises(LoadLimitExceededError):
            adapter.execute_canonical(
                spec=LoadTestSpec(target_url=target_url, target_rps=50.0, vus=2, duration_seconds=0.3),
                approved_limits=ApprovedTrafficLimits(max_rps=10.0, max_vus=4, max_duration_seconds=2.0, max_total_requests=20),
                target_verified=True,
                consent_recorded=True,
                registry=active_reg,
                allow_loopback_fixture=True,
                raise_on_refusal=True,
                **_ctx(),
            )
        assert state["count"] == 0

        # 3. Refused when default non-active registry is used -> zero requests hit server
        refused_reg = adapter.execute_canonical(
            spec=LoadTestSpec(target_url=target_url, target_rps=10.0, vus=2, duration_seconds=0.3),
            approved_limits=ApprovedTrafficLimits(max_rps=20.0, max_vus=4, max_duration_seconds=2.0, max_total_requests=20),
            target_verified=True,
            consent_recorded=True,
            registry=EngineRegistry(),
            allow_loopback_fixture=True,
            **_ctx(),
        )
        assert refused_reg.evidence_state == EvidenceState.NOT_VERIFIED
        assert state["count"] == 0

        # 4. Bounded load run executes cleanly within cap against real ThreadingHTTPServer
        limits = ApprovedTrafficLimits(
            max_rps=25.0,
            max_vus=4,
            max_duration_seconds=2.0,
            max_total_requests=8,
        )
        spec = LoadTestSpec(
            target_url=target_url,
            target_rps=20.0,
            vus=3,
            duration_seconds=0.4,
            p95_latency_threshold_ms=1000.0,
            max_error_rate=0.0,
        )
        res = adapter.execute_canonical(
            spec=spec,
            approved_limits=limits,
            target_verified=True,
            consent_recorded=True,
            registry=active_reg,
            allow_loopback_fixture=True,
            **_ctx(),
        )
        assert res.evidence_state == EvidenceState.PASS, res.errors
        assert 1 <= state["count"] <= limits.max_total_requests
        assert res.metadata["total_requests"] == state["count"]
        assert res.metadata["successful_requests"] == state["count"]
        assert res.metadata["cancelled"] is False
        assert res.metadata["max_requests_cap"] == limits.max_total_requests
        assert res.provenance.is_complete()


def test_real_loopback_instant_mid_run_cancellation_stops_requests(tmp_path: Path) -> None:
    lock = threading.Lock()
    cancel_token = threading.Event()
    state = {"count": 0, "count_at_cancel": None}
    cancel_trigger_count = 3

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            with lock:
                state["count"] += 1
                if state["count"] >= cancel_trigger_count and not cancel_token.is_set():
                    state["count_at_cancel"] = state["count"]
                    cancel_token.set()
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    active_reg = _active_registry(tmp_path, "E17")
    adapter = LocustAdapter()

    with _loopback_server(_Handler) as (base_url, _):
        target_url = f"{base_url}/load"
        limits = ApprovedTrafficLimits(
            max_rps=20.0,
            max_vus=4,
            max_duration_seconds=10.0,
            max_total_requests=200,
        )
        spec = LoadTestSpec(
            target_url=target_url,
            target_rps=20.0,
            vus=4,
            duration_seconds=10.0,
        )

        t0 = time.monotonic()
        res = adapter.execute_canonical(
            spec=spec,
            approved_limits=limits,
            target_verified=True,
            consent_recorded=True,
            cancel_token=cancel_token,
            registry=active_reg,
            allow_loopback_fixture=True,
            **_ctx(),
        )
        elapsed = time.monotonic() - t0

        assert cancel_token.is_set()
        assert elapsed < 2.5  # Stopped instantaneously, well short of 10.0s duration
        assert res.evidence_state == EvidenceState.NOT_VERIFIED
        assert res.evidence_state != EvidenceState.PASS
        assert res.metadata["cancelled"] is True
        assert cancel_trigger_count <= state["count"] <= 15  # Stopped well short of 200 cap
        assert res.metadata["total_requests"] <= state["count"]

        count_right_after = state["count"]
        time.sleep(0.1)
        assert state["count"] == count_right_after

        # Pre-cancelled token sends zero requests
        pre_cancelled = threading.Event()
        pre_cancelled.set()
        res_pre = adapter.execute_canonical(
            spec=spec,
            approved_limits=limits,
            target_verified=True,
            consent_recorded=True,
            cancel_token=pre_cancelled,
            registry=active_reg,
            allow_loopback_fixture=True,
            **_ctx(),
        )
        assert res_pre.evidence_state == EvidenceState.NOT_VERIFIED
        assert state["count"] == count_right_after


def test_real_loopback_load_error_rate_and_secret_redaction(tmp_path: Path) -> None:
    class _LeakingErrorHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"error": f"db failed key={SYNTHETIC_SECRET_AWS} token={SYNTHETIC_SECRET_GH}"}).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    active_reg = _active_registry(tmp_path, "E17")
    adapter = K6Adapter()

    with _loopback_server(_LeakingErrorHandler) as (base_url, _):
        res = adapter.execute_canonical(
            spec=LoadTestSpec(
                target_url=f"{base_url}/fail",
                target_rps=20.0,
                vus=2,
                duration_seconds=0.3,
                max_error_rate=0.05,
            ),
            approved_limits=ApprovedTrafficLimits(max_rps=20.0, max_vus=4, max_duration_seconds=2.0, max_total_requests=6),
            target_verified=True,
            consent_recorded=True,
            registry=active_reg,
            allow_loopback_fixture=True,
            **_ctx(),
        )
        assert res.evidence_state == EvidenceState.FAIL
        rule_ids = {f.rule_id for f in res.findings}
        assert "load-test-error-rate-exceeded" in rule_ids
        assert "load-test-secret-leakage" in rule_ids
        assert check_provenance_coverage(res.findings).coverage_ratio == 1.0
        dumped = res.model_dump(mode="json")
        assert_no_raw_secret(dumped, SYNTHETIC_SECRET_AWS)
        assert_no_raw_secret(dumped, SYNTHETIC_SECRET_GH)


def test_real_loopback_e20_resilience_and_recovery_end_to_end(tmp_path: Path) -> None:
    lock = threading.Lock()
    state = {"retry_hits": 0}

    class _ResilientHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/fault":
                body = b'{"error":"downstream saturated"}'
                self.send_response(503)
            elif self.path == "/retry":
                with lock:
                    state["retry_hits"] += 1
                    hit = state["retry_hits"]
                if hit < 3:
                    body = b'{"error":"try again"}'
                    self.send_response(503)
                else:
                    body = b'{"status":"ok"}'
                    self.send_response(200)
            elif self.path == "/degraded":
                body = b'{"status":"degraded","cached":true}'
                self.send_response(503)
                self.send_header("Retry-After", "5")
            elif self.path == "/health":
                body = b'{"status":"healthy"}'
                self.send_response(200)
            else:
                body = b'{"error":"not found"}'
                self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    active_reg = _active_registry(tmp_path, "E20")
    adapter = ResilienceRecoveryAdapter()
    policy = ResiliencePolicyConfig(
        failure_threshold=3,
        recovery_timeout_seconds=0.05,
        max_retries=3,
        base_backoff_seconds=0.005,
        max_backoff_seconds=0.02,
    )

    with _loopback_server(_ResilientHandler) as (base_url, _):
        res = adapter.execute_canonical(
            target_url=base_url,
            target_verified=True,
            consent_recorded=True,
            policy=policy,
            registry=active_reg,
            allow_loopback_fixture=True,
            **_ctx(),
        )
        assert res.evidence_state == EvidenceState.PASS, res.errors
        assert len(res.findings) == 0
        obs_rules = {o.rule_id for o in res.observations}
        assert {
            "pass-resilience-circuit-breaker",
            "pass-resilience-retry-backoff",
            "pass-resilience-graceful-degradation",
            "pass-resilience-recovery",
        } == obs_rules
        assert res.metadata["circuit_breaker"]["short_circuited"] is True
        assert res.metadata["retry_backoff"]["recovered_within_budget"] is True
        assert res.metadata["recovery"]["recovered_ok"] is True
        assert res.metadata["recovery"]["post_probe_breaker_state"] == "closed"
