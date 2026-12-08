"""Run the baseline audit fixture suite with ephemeral state and per-case evidence.

Use python backend/tests/run_baseline_review.py OUTPUT [pytest options].
Set PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 for a reproducible local run. The socket
guard is a test fixture, not authorization to execute unsupported workloads.
"""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / "backend"))
state = threading.local()
original_pair = socket.socketpair
original_connect = socket.socket.connect

# Exact node IDs from the previous inventory. A and revised D cases run.
CLASSIFIED_CASES = (
    (
        "A",
        "Runnable with a local Git fixture or with explicit CLI/sandbox substitution.",
        (
            "backend/tests/integration/test_import_at01.py::"
            "test_at01_node_fixture_sha_and_framework",
            "backend/tests/integration/test_import_at01.py::"
            "test_at01_python_fixture_sha_and_framework",
            "backend/tests/unit/test_adapter_contracts.py::"
            "test_gitleaks_adapter_contract",
            "backend/tests/unit/test_adapter_contracts.py::"
            "test_semgrep_adapter_contract",
            "backend/tests/unit/test_tool_doctor.py::"
            "test_run_tool_diagnostics_coverage",
        ),
    ),
    (
        "B",
        "Requires the verified Phase 03 static execution sandbox and verified tools for end-to-end assessment.",
        (
            "backend/tests/integration/test_at04_sqli.py::"
            "test_at04_sql_injection_with_real_locator",
            "backend/tests/integration/test_at05_rate_limiting.py::"
            "test_at05_rate_limiting_yields_potential_gap",
            "backend/tests/integration/test_at06_dto_exposure.py::"
            "test_at06_dto_sensitive_field_exposure",
            "backend/tests/integration/test_at07_dependency_cve.py::"
            "test_at07_known_vulnerable_dependency_detected",
            "backend/tests/integration/test_at09_at14_dpdp.py::"
            "test_at11_personal_data_exposure_linkage_no_breach",
            "backend/tests/integration/test_at09_at14_dpdp.py::"
            "test_at13_penalty_schedule_ceilings_and_prohibited_phrases",
            "backend/tests/integration/test_at18_unsupported_framework.py::"
            "test_at18_unsupported_framework_yields_not_verified",
            "backend/tests/integration/test_repo_upload.py::"
            "test_upload_zip_and_run_full_audit",
            "backend/tests/integration/test_step2_worker_execution.py::"
            "test_step2_vulnerable_node_api_audit_and_tool_runs",
            "backend/tests/integration/test_step2_worker_execution.py::"
            "test_step2_vulnerable_python_api_audit_and_tool_runs",
            "backend/tests/integration/test_step8_api_worker_pipeline.py::"
            "test_step8_end_to_end_worker_pipeline_with_api_security",
            "backend/tests/security/test_at03_redaction.py::"
            "test_at03_secret_redaction_and_absence_everywhere",
            "backend/tests/unit/test_step4_sast_secrets_sbom.py::"
            "test_git_history_deleted_secret_detection_and_redaction",
            "backend/tests/unit/test_step5_iac_cloud_config.py::"
            "test_step5_end_to_end_worker_pipeline_with_iac",
            "backend/tests/unit/test_step6_database_security.py::"
            "test_step6_end_to_end_worker_pipeline_with_db_scanner",
        ),
    ),
    (
        "C",
        "Requires a future runtime, API assurance or continuous-assessment engine and its safe fixture runner.",
        (
            "backend/tests/integration/test_dast_pipeline.py::"
            "test_dast_pipeline_lab_benchmark_simulation",
            "backend/tests/unit/test_step6_database_security.py::"
            "test_step6_runtime_scanner_verified_target_zero_data_extraction",
            "backend/tests/unit/test_step7_dast_engine.py::"
            "test_dast_backend_tester_probes_and_error_leakage",
            "backend/tests/unit/test_step7_dast_engine.py::"
            "test_dast_pipeline_zero_data_extraction_and_progress_events",
            "backend/tests/unit/test_step9_auth_authz.py::"
            "test_authz_matrix_clean_app_produces_pass_evidenced",
            "backend/tests/unit/test_step9_auth_authz.py::"
            "test_authz_matrix_credential_absence_proof",
            "backend/tests/unit/test_step9_auth_authz.py::"
            "test_authz_matrix_detects_horizontal_idor_and_vertical_bfla",
        ),
    ),
    (
        "D",
        "Reopened as a refusal-before-network contract for the intentionally disabled runtime.",
        (
            "backend/tests/integration/test_dast_pipeline.py::"
            "test_dast_pipeline_blocks_ssrf_and_metadata_destinations",
            "backend/tests/integration/test_dast_pipeline.py::"
            "test_dast_pipeline_rejects_unverified_target_and_missing_consent",
            "backend/tests/unit/test_step6_database_security.py::"
            "test_step6_runtime_scanner_blocks_private_and_gov_targets",
            "backend/tests/unit/test_step6_database_security.py::"
            "test_step6_runtime_scanner_blocks_unverified_target",
        ),
    ),
    (
        "D",
        "Phase 01.5 replaced hosted-execution expectations with defensive refusal.",
        (
            "backend/tests/unit/test_sandbox_backends.py::"
            "test_get_sandbox_engine_hosted_in_production",
            "backend/tests/unit/test_sandbox_backends.py::"
            "test_hosted_container_sandbox_execution",
        ),
    ),
)
PREVIOUSLY_BLOCKED = {
    node: (category, reason)
    for category, reason, nodes in CLASSIFIED_CASES
    for node in nodes
}


def internal_pair(*args, **kwargs):
    state.in_pair = True
    try:
        return original_pair(*args, **kwargs)
    finally:
        state.in_pair = False

def deny_network(*args, **kwargs):
    raise socket.gaierror("Phase 01 offline fixture run")

def connect(sock, address):
    if getattr(state, "in_pair", False) and isinstance(address, tuple) and address[0] in ("127.0.0.1", "::1"):
        return original_connect(sock, address)
    return deny_network()

class Inventory:
    def __init__(self):
        self.results = {}

    def pytest_collection_modifyitems(self, items):
        for item in items:
            node = item.nodeid
            category, rationale = PREVIOUSLY_BLOCKED.get(node.replace("\\", "/"), (None, None))
            blocked = category in {"B", "C", "E"}
            self.results[node] = {
                "outcome": "blocked" if blocked else "unreported",
                "classification": category,
                "reason": rationale,
            }
            if blocked:
                item.add_marker(pytest.mark.skip(reason=f"{category}: {rationale}"))

    def pytest_runtest_logreport(self, report):
        result = self.results[report.nodeid]
        if result["outcome"] != "blocked" and report.when == "call":
            result["outcome"] = report.outcome
        if report.failed:
            result["outcome"] = "failed"
            result["reason"] = str(report.longrepr).splitlines()[-1][:240]
        elif report.skipped and result["outcome"] != "blocked":
            result["outcome"] = "skipped"
            result["reason"] = str(report.longrepr)

destination = Path(sys.argv[1]).resolve()
inventory = Inventory()
with tempfile.TemporaryDirectory(prefix="securescan-phase013-") as scratch:
    os.environ.update({
        "ENVIRONMENT": "test", "DATABASE_URL": "sqlite:///" + (Path(scratch) / "tests.db").as_posix(),
        "WORKTREE_STORAGE_DIR": str(Path(scratch) / "worktrees"),
        "REPORTS_STORAGE_DIR": str(Path(scratch) / "reports"),
        "REDIS_URL": "redis://127.0.0.1:1/0", "AI_EXPLAIN_ENABLED": "false",
    })
    with patch.object(socket, "socketpair", internal_pair), patch.object(socket, "getaddrinfo", deny_network), patch.object(socket, "create_connection", deny_network), patch.object(socket.socket, "connect", connect), patch.object(socket.socket, "connect_ex", deny_network):
        result = pytest.main(sys.argv[2:] or ["backend/tests"], plugins=[inventory])
    from app.core.db import engine
    engine.dispose()
destination.parent.mkdir(parents=True, exist_ok=True)
destination.write_text(json.dumps(inventory.results, indent=2), encoding="utf-8")
raise SystemExit(result)

