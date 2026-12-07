"""Unit tests for WO-09 API & Database Assurance engines (E09, E16, E21)."""
from __future__ import annotations

import inspect
import json
import shutil
import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI
from pydantic import BaseModel
from starlette.testclient import TestClient

from app.core.errors import ConsentRequiredError, SSRFBlockedError, TargetNotVerifiedError
from app.core.security import assert_no_raw_secret
from app.evidence.correlator import check_provenance_coverage
from app.evidence.schemas import CanonicalFinding, EvidenceState
from app.execution.engine_registry import EngineRegistry, EngineState
from app.scanners.api_db import (
    API_DB_ADAPTER_CLASSES,
    ApiContractFuzzAdapter,
    BaseReadOnlyDbConnector,
    DatabaseAssuranceAdapter,
    ExternalServiceHealthAdapter,
    ExternalServiceSpec,
    MAX_SERVICES_PER_RUN,
    NewmanAdapter,
    PostgresReadOnlyConnector,
    ReadOnlySqlViolationError,
    SchemathesisAdapter,
    SqliteReadOnlyConnector,
    validate_readonly_sql,
)

pytestmark = pytest.mark.api_db_assurance

SYNTHETIC_SECRETS = (
    "AKIAIOSFODNN7EXAMPLE9999",
    "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig1234567890",
    "Sup3rSecretDbPass99",
)


def _ctx() -> dict[str, str]:
    return {
        "organization_id": "org-wo09",
        "project_id": "proj-wo09",
        "scan_id": "scan-wo09",
        "asset_id": "asset-wo09",
        "repo_revision": "deadbeef1234",
    }


def _active_registry(tmp_path: Path, engine_id: str) -> EngineRegistry:
    reg_copy = tmp_path / f"registry_{engine_id}.json"
    shutil.copyfile(EngineRegistry().path, reg_copy)
    reg = EngineRegistry(reg_copy)
    reg.set_state(engine_id, EngineState.ACTIVE)
    return reg


@pytest.mark.parametrize("tool_name,adapter_cls", list(API_DB_ADAPTER_CLASSES.items()))
def test_wo09_adapters_declare_contract_and_block_unactivated_registry(
    tmp_path: Path, tool_name: str, adapter_cls
) -> None:
    adapter = adapter_cls()
    assert adapter.engine_id in {"E09", "E16", "E21"}
    assert adapter.tool_name == tool_name
    assert adapter.timeout_seconds > 0
    assert adapter.failure_semantics["crash"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["timeout"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["malformed_output"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["target_unverified"] == EvidenceState.NOT_VERIFIED.value
    assert ApiContractFuzzAdapter is SchemathesisAdapter

    default_reg = EngineRegistry()
    assert not default_reg.is_runnable(adapter.engine_id)
    assert default_reg.get(adapter.engine_id).state == EngineState.UNAVAILABLE

    if adapter.engine_id == "E09":
        res = adapter.execute_canonical(
            base_url="https://api.example.com",
            target_verified=True,
            consent_recorded=True,
            registry=default_reg,
            **_ctx(),
        )
        assert res.evidence_state == EvidenceState.NOT_VERIFIED
    elif adapter.engine_id == "E21":
        res = adapter.execute_canonical(
            services=[{"service_id": "svc-1", "name": "auth", "health_url": "https://api.example.com/health"}],
            target_verified=True,
            consent_recorded=True,
            registry=default_reg,
            **_ctx(),
        )
        assert res.evidence_state == EvidenceState.NOT_VERIFIED


@pytest.mark.parametrize(
    "bad_kwargs,exc_type",
    [
        ({"base_url": "https://api.example.com", "target_verified": False, "consent_recorded": True}, TargetNotVerifiedError),
        ({"base_url": "https://api.example.com", "target_verified": True, "consent_recorded": False}, ConsentRequiredError),
        ({"base_url": "http://169.254.169.254/latest/meta-data/", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"base_url": "http://10.0.0.5:8000/openapi.json", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"base_url": "http://127.0.0.1:8000/api", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"base_url": "https://portal.gov.in/api", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"base_url": "https://user:secretpass@api.example.com", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
    ],
)
def test_e09_enforces_ownership_consent_and_antissrf_gates(bad_kwargs: dict, exc_type: type[Exception]) -> None:
    adapter = SchemathesisAdapter()
    res = adapter.execute_canonical(allow_fixture_mode=True, **bad_kwargs, **_ctx())
    assert res.evidence_state == EvidenceState.NOT_VERIFIED
    assert res.evidence_state != EvidenceState.PASS

    with pytest.raises(exc_type):
        adapter.execute_canonical(allow_fixture_mode=True, raise_on_refusal=True, **bad_kwargs, **_ctx())


def test_e09_schemathesis_fixture_checks_contract_fuzz_and_redaction() -> None:
    app = FastAPI()

    class ItemCreate(BaseModel):
        name: str
        qty: int

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/items/{item_id}")
    def get_item(item_id: int):
        # Returns string for documented integer field -> schema violation + leaks secret
        return {"id": "not-an-int", "token": SYNTHETIC_SECRETS[0]}

    @app.post("/items")
    def create_item(body: dict):
        # Accepts empty dict without validation, crashes on non-numeric query
        if body == {}:
            return {"accepted": True}
        return {"id": 1, "name": body.get("name", "ok")}

    @app.get("/boom/{item_id}")
    def boom(item_id: str):
        if item_id == "__fuzz_non_numeric__":
            return {"error": "Traceback (most recent call last): internal"}
        return {"ok": True}

    tc = TestClient(app)

    def _client(method: str, path: str, *, params=None, json_body=None, headers=None):
        if path.startswith("/boom") and params and params.get("limit") == "__fuzz_non_numeric__":
            return {"status_code": 500, "text": f"Traceback (most recent call last): secret={SYNTHETIC_SECRETS[1]}"}
        return tc.request(method, path, params=params, json=json_body, headers=headers)

    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": {
            "/health": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["status"],
                                        "properties": {"status": {"type": "string"}},
                                    }
                                }
                            },
                        }
                    }
                }
            },
            "/items/{item_id}": {
                "get": {
                    "parameters": [{"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "responses": {
                        "200": {
                            "description": "Item",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id"],
                                        "properties": {"id": {"type": "integer"}},
                                    }
                                }
                            },
                        }
                    },
                }
            },
            "/items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {"name": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "Created"}},
                }
            },
            "/boom/{item_id}": {
                "get": {
                    "parameters": [
                        {"name": "item_id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer"}},
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    res = SchemathesisAdapter().execute_canonical(
        base_url="http://127.0.0.1:8000",
        target_verified=True,
        consent_recorded=True,
        openapi_spec=spec,
        client_fn=_client,
        allow_fixture_mode=True,
        allow_loopback_fixture=True,
        **_ctx(),
    )
    assert res.evidence_state == EvidenceState.FAIL
    rule_ids = {f.rule_id for f in res.findings}
    assert "api-contract-schema-mismatch" in rule_ids
    assert "api-contract-sensitive-data-leakage" in rule_ids
    assert "api-fuzz-accepted-invalid-payload" in rule_ids
    assert "api-fuzz-unhandled-server-error" in rule_ids
    assert any(o.rule_id == "pass-api-contract-conformance" and o.evidence_state == EvidenceState.PASS for o in res.observations)
    assert all(isinstance(f, CanonicalFinding) for f in res.findings)
    assert check_provenance_coverage(res.findings).coverage_ratio == 1.0

    dumped = res.model_dump(mode="json")
    for secret in SYNTHETIC_SECRETS:
        assert_no_raw_secret(dumped, secret)


def test_e09_newman_and_crash_timeout_malformed_map_to_error(tmp_path: Path, monkeypatch) -> None:
    adapter = SchemathesisAdapter()
    newman = NewmanAdapter()

    # 1. Timeout in client_fn -> EvidenceState.ERROR
    def _timeout_client(*args, **kwargs):
        raise TimeoutError("upstream request exceeded 5s")

    res_timeout = adapter.execute_canonical(
        base_url="https://api.example.com",
        target_verified=True,
        consent_recorded=True,
        openapi_spec={"openapi": "3.0.0", "paths": {"/ping": {"get": {"responses": {"200": {"description": "ok"}}}}}},
        client_fn=_timeout_client,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_timeout.evidence_state == EvidenceState.ERROR

    # 2. Crash in client_fn -> EvidenceState.ERROR (with secret redacted)
    def _crash_client(*args, **kwargs):
        raise RuntimeError(f"connection failure with token={SYNTHETIC_SECRETS[2]}")

    res_crash = adapter.execute_canonical(
        base_url="https://api.example.com",
        target_verified=True,
        consent_recorded=True,
        openapi_spec={"openapi": "3.0.0", "paths": {"/ping": {"get": {"responses": {"200": {"description": "ok"}}}}}},
        client_fn=_crash_client,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_crash.evidence_state == EvidenceState.ERROR
    assert_no_raw_secret(res_crash.model_dump(mode="json"), SYNTHETIC_SECRETS[2])

    # 3. Malformed OpenAPI spec & malformed Schemathesis/Newman JSON -> EvidenceState.ERROR
    res_bad_spec = adapter.execute_canonical(
        base_url="https://api.example.com",
        target_verified=True,
        consent_recorded=True,
        openapi_spec="{not valid json",
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_bad_spec.evidence_state == EvidenceState.ERROR

    res_bad_report = newman.normalize_canonical("{bad-json", **_ctx())
    assert res_bad_report.evidence_state == EvidenceState.ERROR

    # 4. Missing schemathesis binary when active without client_fn -> NOT_VERIFIED
    reg = _active_registry(tmp_path, "E09")
    monkeypatch.setattr("app.scanners.api_db.e09_api_contract.find_cli_tool", lambda _: None)
    res_missing_bin = adapter.execute_canonical(
        base_url="https://api.example.com",
        target_verified=True,
        consent_recorded=True,
        openapi_spec={"openapi": "3.0.0", "paths": {"/ping": {"get": {"responses": {"200": {"description": "ok"}}}}}},
        registry=reg,
        **_ctx(),
    )
    assert res_missing_bin.evidence_state == EvidenceState.NOT_VERIFIED

    # 5. Valid Newman report normalization
    newman_report = {
        "run": {
            "executions": [
                {
                    "item": {"name": "Get Profile"},
                    "request": {"method": "GET", "url": {"path": ["api", "profile"]}},
                    "response": {"code": 500},
                },
                {
                    "item": {"name": "Health"},
                    "request": {"method": "GET", "url": {"path": ["health"]}},
                    "response": {"code": 200},
                },
            ],
            "failures": [
                {"source": {"name": "Get Profile"}, "error": {"message": f"Expected 200, leaked password={SYNTHETIC_SECRETS[3]}"}}
            ],
        }
    }
    res_newman = newman.execute_canonical(
        base_url="https://api.example.com",
        target_verified=True,
        consent_recorded=True,
        raw_report=newman_report,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_newman.evidence_state == EvidenceState.FAIL
    assert len(res_newman.findings) == 1
    assert_no_raw_secret(res_newman.model_dump(mode="json"), SYNTHETIC_SECRETS[3])


def test_e16_no_write_capability_exists_in_db_connectors_api_surface(tmp_path: Path) -> None:
    """Explicitly assert that NO write/DDL/DML method exists on any DB connector class."""
    forbidden_methods = {
        "execute",
        "executemany",
        "executescript",
        "write",
        "insert",
        "update",
        "delete",
        "drop",
        "alter",
        "create",
        "truncate",
        "grant",
        "revoke",
        "commit",
        "rollback",
        "mutate",
    }
    for cls in (BaseReadOnlyDbConnector, SqliteReadOnlyConnector, PostgresReadOnlyConnector):
        member_names = {name.lower() for name, _ in inspect.getmembers(cls)}
        overlap = member_names & forbidden_methods
        assert not overlap, f"{cls.__name__} exposes prohibited write/execution methods: {overlap}"

    db_file = tmp_path / "ro_surface.sqlite3"
    setup_conn = sqlite3.connect(db_file)
    setup_conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    setup_conn.execute("INSERT INTO items (name) VALUES ('alpha')")
    setup_conn.commit()
    setup_conn.close()

    with SqliteReadOnlyConnector(db_file) as conn:
        assert conn.is_readonly is True
        assert conn.dialect == "sqlite"
        for m in forbidden_methods:
            assert not hasattr(conn, m)
        rows = conn.query_readonly("SELECT id, name FROM items")
        assert rows == [{"id": 1, "name": "alpha"}]


@pytest.mark.parametrize(
    "forbidden_sql",
    [
        "INSERT INTO users (name) VALUES ('evil')",
        "UPDATE users SET role = 'admin'",
        "DELETE FROM users WHERE id = 1",
        "DROP TABLE users",
        "ALTER TABLE users ADD COLUMN backdoor TEXT",
        "CREATE TABLE evil (id INT)",
        "TRUNCATE TABLE users",
        "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO PUBLIC",
        "REVOKE SELECT ON users FROM auditor",
        "REPLACE INTO users (id, name) VALUES (1, 'x')",
        "MERGE INTO users USING src ON users.id = src.id WHEN MATCHED THEN DELETE",
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
        "DETACH DATABASE main",
        "VACUUM",
        "SET default_transaction_read_only = off",
        "COPY users TO '/tmp/leak.csv'",
        "CALL dangerous_proc()",
        "EXECUTE 'DROP TABLE users'",
        "SELECT 1; DROP TABLE users;",
        "/* stealth */ DELETE FROM users",
        "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
        "EXPLAIN ANALYZE DELETE FROM users",
        "PRAGMA foreign_keys = ON",
        "PRAGMA journal_mode = WAL",
        "SELECT pg_terminate_backend(1234)",
        "SELECT load_extension('/tmp/evil.so')",
        "SELECT 1 /* unterminated",
        "",
    ],
)
def test_e16_sql_guard_and_connectors_reject_all_write_ddl_dml(tmp_path: Path, forbidden_sql: str) -> None:
    with pytest.raises(ReadOnlySqlViolationError):
        validate_readonly_sql(forbidden_sql)

    db_file = tmp_path / "guard.sqlite3"
    setup_conn = sqlite3.connect(db_file)
    setup_conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
    setup_conn.commit()
    setup_conn.close()

    with SqliteReadOnlyConnector(db_file) as s_conn:
        with pytest.raises(ReadOnlySqlViolationError):
            s_conn.query_readonly(forbidden_sql)
        # Verify SQLite driver itself also refuses writes at the C engine layer
        with pytest.raises(sqlite3.OperationalError):
            s_conn._conn.execute("CREATE TABLE should_fail (id INT)")

    class _FakeCursor:
        description = [("ok",)]
        def execute(self, *args, **kwargs):
            raise AssertionError("Driver execute() must never be reached for forbidden SQL!")
        def fetchall(self):
            return []
        def close(self):
            pass

    class _FakePgConn:
        def cursor(self):
            return _FakeCursor()
        def close(self):
            pass

    with PostgresReadOnlyConnector(connection_factory=_FakePgConn) as p_conn:
        with pytest.raises(ReadOnlySqlViolationError):
            p_conn.query_readonly(forbidden_sql)


def test_e16_error_normalization_and_dsn_secret_redaction() -> None:
    adapter = DatabaseAssuranceAdapter()
    dsn_secret = f"postgresql://svc_user:{SYNTHETIC_SECRETS[3]}@db.example.com:5432/prod"
    res = adapter.error_result(
        reason=f"Connection timeout to {dsn_secret}",
        status="TIMEOUT",
        exit_code=124,
        **_ctx(),
    )
    assert res.evidence_state == EvidenceState.ERROR
    assert_no_raw_secret(res.model_dump(mode="json"), SYNTHETIC_SECRETS[3])
    assert "[REDACTED:url-credential]" in res.errors[0]

    res_bad = adapter.normalize_canonical("{not json", **_ctx())
    assert res_bad.evidence_state == EvidenceState.ERROR


def test_e21_external_service_health_ssrf_bounds_tls_sla_and_error_semantics() -> None:
    adapter = ExternalServiceHealthAdapter()

    # 1. Anti-SSRF & ownership/consent gates
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.10/health",
        "http://127.0.0.1:9000/health",
        "https://service.gov.in/health",
        "https://user:secretpass@api.example.com/health",
    ):
        res_ssrf = adapter.execute_canonical(
            services=[{"service_id": "s1", "name": "internal", "health_url": bad_url}],
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            **_ctx(),
        )
        assert res_ssrf.evidence_state == EvidenceState.NOT_VERIFIED

    # 2. Bounded batch cap
    too_many = [
        {"service_id": f"s{i}", "name": f"svc-{i}", "health_url": "https://api.example.com/health"}
        for i in range(MAX_SERVICES_PER_RUN + 1)
    ]
    res_cap = adapter.execute_canonical(
        services=too_many,
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_cap.evidence_state == EvidenceState.ERROR

    # 3. Healthy service -> PASS
    res_ok = adapter.execute_canonical(
        services=[
            ExternalServiceSpec(
                service_id="payments",
                name="Payments Gateway",
                health_url="https://payments.example.com/health",
                max_latency_ms=1000,
                required_json_keys=["status"],
            )
        ],
        client_fn=lambda *a, **kw: {"status_code": 200, "json": {"status": "healthy"}, "elapsed_ms": 42},
        tls_probe_fn=lambda host, port, timeout: {"verified": True, "tls_version": "TLSv1.3", "days_remaining": 90},
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_ok.evidence_state == EvidenceState.PASS
    assert len(res_ok.observations) == 1
    assert res_ok.findings == []

    # 4. Failures: plaintext HTTP, expiring TLS, unhealthy status, SLA breach, leaked secret
    res_fail = adapter.execute_canonical(
        services=[
            {
                "service_id": "legacy",
                "name": "Legacy Auth",
                "health_url": "http://legacy.example.com/health",
                "require_tls": True,
                "max_latency_ms": 100,
            },
            {
                "service_id": "billing",
                "name": "Billing API",
                "health_url": "https://billing.example.com/health",
                "min_cert_validity_days": 30,
                "max_latency_ms": 100,
            },
        ],
        client_fn=lambda method, url, **kw: (
            {"status_code": 503, "text": f"Down token={SYNTHETIC_SECRETS[0]}", "elapsed_ms": 250}
            if "billing" in url
            else {"status_code": 200, "text": "ok", "elapsed_ms": 10}
        ),
        tls_probe_fn=lambda host, port, timeout: {"verified": True, "tls_version": "TLSv1.1", "days_remaining": 5},
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_fail.evidence_state == EvidenceState.FAIL
    rule_ids = {f.rule_id for f in res_fail.findings}
    assert "ext-service-plaintext-http" in rule_ids
    assert "ext-service-tls-deprecated-protocol" in rule_ids
    assert "ext-service-tls-certificate-expiring-soon" in rule_ids
    assert "ext-service-unhealthy-status" in rule_ids
    assert "ext-service-sla-latency-breach" in rule_ids
    assert "ext-service-secret-leakage" in rule_ids
    assert_no_raw_secret(res_fail.model_dump(mode="json"), SYNTHETIC_SECRETS[0])

    # 5. Timeout / malformed JSON / crash -> ERROR
    res_to = adapter.execute_canonical(
        services=[{"service_id": "s1", "name": "slow", "health_url": "https://api.example.com/health"}],
        client_fn=lambda *a, **kw: (_ for _ in ()).throw(TimeoutError("connect timed out")),
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_to.evidence_state == EvidenceState.ERROR

    res_malformed = adapter.execute_canonical(
        services=[
            {
                "service_id": "s1",
                "name": "bad-json",
                "health_url": "https://api.example.com/health",
                "required_json_keys": ["status"],
            }
        ],
        client_fn=lambda *a, **kw: {"status_code": 200, "text": "<html>not json</html>", "elapsed_ms": 5},
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert res_malformed.evidence_state == EvidenceState.ERROR
