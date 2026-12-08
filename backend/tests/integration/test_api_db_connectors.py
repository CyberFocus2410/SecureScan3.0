"""Integration tests for WO-09 tenant-isolated DB connectors and live fixture API/DB assurance."""
from __future__ import annotations

import shutil
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.membership_service import (
    assign_organization_role,
    assign_project_role,
    bootstrap_organization_with_owner,
)
from app.authorization.permissions import Permission, PrincipalType
from app.core.db import Base
from app.core.security import assert_no_raw_secret
from app.evidence.correlator import check_provenance_coverage
from app.evidence.schemas import EvidenceState
from app.execution.credentials import LocalDevScopedCredentialProvider
from app.execution.engine_registry import EngineRegistry, EngineState
import app.models  # noqa: F401
from app.scanners.api_db import (
    AuthorizedDbConnectorManager,
    ConnectorAccessError,
    DatabaseAssuranceAdapter,
    DbBackupPolicy,
    DbTargetConfig,
    ExternalServiceHealthAdapter,
    ExternalServiceSpec,
    NewmanAdapter,
    ReadOnlySqlViolationError,
    SchemathesisAdapter,
)
from app.services.platform_foundation import create_project, create_user

pytestmark = pytest.mark.api_db_assurance


class _DemoOrderIn(BaseModel):
    item_id: int


def _sqlite_platform_db(tmp_path: Path):
    url = "sqlite:///" + (tmp_path / "platform_wo09.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, Session


def _principal(user_id: str) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(user_id=user_id, principal_type=PrincipalType.HUMAN_USER, is_active=True)


def _active_registry(tmp_path: Path, engine_id: str) -> EngineRegistry:
    reg_copy = tmp_path / f"registry_{engine_id}.json"
    shutil.copyfile(EngineRegistry().path, reg_copy)
    reg = EngineRegistry(reg_copy)
    reg.set_state(engine_id, EngineState.ACTIVE)
    return reg


def _seed_tenants(db):
    u_oa = create_user(db, display_name="Org A Owner")
    u_sec_a = create_user(db, display_name="Org A SecEng")
    u_view_a = create_user(db, display_name="Org A Viewer")
    u_ob = create_user(db, display_name="Org B Owner")
    u_sec_b = create_user(db, display_name="Org B SecEng")
    db.commit()

    org_a, _ = bootstrap_organization_with_owner(
        db, creator_principal=_principal(u_oa.id), name="Org A", slug="wo09-org-a"
    )
    org_b, _ = bootstrap_organization_with_owner(
        db, creator_principal=_principal(u_ob.id), name="Org B", slug="wo09-org-b"
    )
    proj_a = create_project(db, organization_id=org_a.id, name="Proj A", slug="wo09-proj-a")
    proj_b = create_project(db, organization_id=org_b.id, name="Proj B", slug="wo09-proj-b")

    assign_organization_role(
        db, actor_principal=_principal(u_oa.id), organization_id=org_a.id, target_user_id=u_sec_a.id, target_role_key="viewer"
    )
    assign_project_role(
        db,
        actor_principal=_principal(u_oa.id),
        organization_id=org_a.id,
        project_id=proj_a.id,
        target_user_id=u_sec_a.id,
        target_role_key="security_engineer",
    )
    assign_organization_role(
        db, actor_principal=_principal(u_oa.id), organization_id=org_a.id, target_user_id=u_view_a.id, target_role_key="viewer"
    )
    assign_project_role(
        db,
        actor_principal=_principal(u_oa.id),
        organization_id=org_a.id,
        project_id=proj_a.id,
        target_user_id=u_view_a.id,
        target_role_key="viewer",
    )
    assign_organization_role(
        db, actor_principal=_principal(u_ob.id), organization_id=org_b.id, target_user_id=u_sec_b.id, target_role_key="viewer"
    )
    assign_project_role(
        db,
        actor_principal=_principal(u_ob.id),
        organization_id=org_b.id,
        project_id=proj_b.id,
        target_user_id=u_sec_b.id,
        target_role_key="security_engineer",
    )
    db.commit()
    return {
        "org_a": org_a,
        "org_b": org_b,
        "proj_a": proj_a,
        "proj_b": proj_b,
        "u_oa": u_oa,
        "u_sec_a": u_sec_a,
        "u_view_a": u_view_a,
        "u_ob": u_ob,
        "u_sec_b": u_sec_b,
    }


def _create_insecure_sqlite_target(db_path: Path) -> Path:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, aadhaar TEXT)")
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, amount INTEGER)")
    conn.execute("INSERT INTO users (email, password, aadhaar) VALUES ('a@example.com', 'plain123', '123456789012')")
    conn.commit()
    conn.close()
    return db_path


def _create_hardened_sqlite_target(db_path: Path) -> Path:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id TEXT, email TEXT, password_hash TEXT, aadhaar_encrypted TEXT)")
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, tenant_id TEXT, amount INTEGER)")
    conn.commit()
    conn.close()
    return db_path


def test_db_connector_authorization_and_cross_tenant_isolation_403_404(tmp_path: Path, monkeypatch) -> None:
    engine, Session = _sqlite_platform_db(tmp_path)
    try:
        db = Session()
        t = _seed_tenants(db)
        target_db = _create_insecure_sqlite_target(tmp_path / "tenant_a.sqlite3")

        creds = LocalDevScopedCredentialProvider()
        manager = AuthorizedDbConnectorManager(credential_provider=creds)
        cfg_a = DbTargetConfig(
            connector_id="conn-a-1",
            organization_id=t["org_a"].id,
            project_id=t["proj_a"].id,
            dialect="sqlite",
            target_name="tenant-a-sqlite",
            sqlite_path=str(target_db),
        )

        # Non-admin viewer cannot register a connector (403/404)
        with pytest.raises(ConnectorAccessError) as exc_reg_view:
            manager.register_connector(
                db, principal=_principal(t["u_view_a"].id), config=cfg_a, not_found_on_deny=False
            )
        assert exc_reg_view.value.status_code == 403

        # Cross-tenant owner cannot register a connector into Org A (404)
        with pytest.raises(ConnectorAccessError) as exc_reg_cross:
            manager.register_connector(
                db, principal=_principal(t["u_ob"].id), config=cfg_a, not_found_on_deny=True
            )
        assert exc_reg_cross.value.status_code == 404

        # Org A owner registers connector cleanly
        manager.register_connector(db, principal=_principal(t["u_oa"].id), config=cfg_a)

        # 1. Anonymous denied (404 default deny / 403 explicit)
        with pytest.raises(ConnectorAccessError) as exc_anon_404:
            manager.authorize_connector_access(
                db,
                principal=None,
                connector_id="conn-a-1",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                not_found_on_deny=True,
            )
        assert exc_anon_404.value.status_code == 404

        with pytest.raises(ConnectorAccessError) as exc_anon_403:
            manager.authorize_connector_access(
                db,
                principal=None,
                connector_id="conn-a-1",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                not_found_on_deny=False,
            )
        assert exc_anon_403.value.status_code == 403

        # 2. Cross-tenant IDOR: Org B security engineer passing Org B scope with Org A connector ID -> 404 / 403
        with pytest.raises(ConnectorAccessError) as exc_idor_1:
            manager.authorize_connector_access(
                db,
                principal=_principal(t["u_sec_b"].id),
                connector_id="conn-a-1",
                organization_id=t["org_b"].id,
                project_id=t["proj_b"].id,
                not_found_on_deny=True,
            )
        assert exc_idor_1.value.status_code == 404

        # 3. Cross-tenant IDOR: Org B security engineer passing Org A scope -> 404 / 403
        with pytest.raises(ConnectorAccessError) as exc_idor_2:
            manager.authorize_connector_access(
                db,
                principal=_principal(t["u_sec_b"].id),
                connector_id="conn-a-1",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                not_found_on_deny=False,
            )
        assert exc_idor_2.value.status_code == 403

        # 4. Unknown connector ID -> 404 without existence leak
        with pytest.raises(ConnectorAccessError) as exc_unknown:
            manager.authorize_connector_access(
                db,
                principal=_principal(t["u_sec_a"].id),
                connector_id="conn-does-not-exist",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                not_found_on_deny=True,
            )
        assert exc_unknown.value.status_code == 404

        # 5. Execution capability unavailable by default -> ASSESSMENT_EXECUTE denied (403) & adapter returns NOT_VERIFIED
        with pytest.raises(ConnectorAccessError) as exc_unavail:
            manager.authorize_connector_access(
                db,
                principal=_principal(t["u_sec_a"].id),
                connector_id="conn-a-1",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                permission=Permission.ASSESSMENT_EXECUTE,
                not_found_on_deny=False,
            )
        assert exc_unavail.value.status_code == 403
        assert exc_unavail.value.reason_code == "EXECUTION_CAPABILITY_UNAVAILABLE"

        # Enable isolated runtime_database capability for authorized tenant test
        monkeypatch.setattr("app.authorization.engine.execution_capabilities", lambda: {"runtime_database": "AVAILABLE"})

        # 6. Viewer lacks ASSESSMENT_EXECUTE -> 403 (not_found_on_deny=False) / 404 (not_found_on_deny=True)
        with pytest.raises(ConnectorAccessError) as exc_viewer:
            manager.authorize_connector_access(
                db,
                principal=_principal(t["u_view_a"].id),
                connector_id="conn-a-1",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                permission=Permission.ASSESSMENT_EXECUTE,
                not_found_on_deny=False,
            )
        assert exc_viewer.value.status_code == 403

        # 7. Authorized Org A security engineer opens strictly read-only connector with short-lived credential
        _, ro_conn, cred = manager.open_readonly_connector(
            db,
            principal=_principal(t["u_sec_a"].id),
            connector_id="conn-a-1",
            organization_id=t["org_a"].id,
            project_id=t["proj_a"].id,
            scan_id="scan-ro-1",
            permission=Permission.ASSESSMENT_EXECUTE,
        )
        try:
            assert ro_conn.is_readonly is True
            assert "db:readonly" in cred.scopes
            assert cred.tenant_id == t["org_a"].id
            assert creds.verify(
                cred.token,
                expected_tenant_id=t["org_a"].id,
                expected_job_id="scan-ro-1",
                required_scope="db:readonly",
            )
            # Cross-tenant credential verification fails
            assert not creds.verify(
                cred.token,
                expected_tenant_id=t["org_b"].id,
                expected_job_id="scan-ro-1",
                required_scope="db:readonly",
            )
            # Write SQL fails on authorized read-only connector
            with pytest.raises(ReadOnlySqlViolationError):
                ro_conn.query_readonly("DELETE FROM users")
        finally:
            ro_conn.close()
            manager.revoke_scan_credentials("scan-ro-1")

        # Credential is revoked after scan closes
        assert not creds.verify(
            cred.token,
            expected_tenant_id=t["org_a"].id,
            expected_job_id="scan-ro-1",
            required_scope="db:readonly",
        )
    finally:
        db.close()
        engine.dispose()


def test_real_sqlite_db_assurance_config_permission_encryption_backup_checks(tmp_path: Path, monkeypatch) -> None:
    engine, Session = _sqlite_platform_db(tmp_path)
    try:
        db = Session()
        t = _seed_tenants(db)
        monkeypatch.setattr("app.authorization.engine.execution_capabilities", lambda: {"runtime_database": "AVAILABLE"})

        insecure_db_path = _create_insecure_sqlite_target(tmp_path / "insecure.sqlite3")
        hardened_db_path = _create_hardened_sqlite_target(tmp_path / "hardened.sqlite3")
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        (backup_dir / "hardened.enc.bak").write_bytes(b"encrypted-backup-blob")

        creds = LocalDevScopedCredentialProvider()
        manager = AuthorizedDbConnectorManager(credential_provider=creds)
        manager.register_connector(
            db,
            principal=_principal(t["u_oa"].id),
            config=DbTargetConfig(
                connector_id="conn-insecure",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                dialect="sqlite",
                target_name="insecure-prod.sqlite3",
                sqlite_path=str(insecure_db_path),
                require_encryption_at_rest=True,
                backup_policy=DbBackupPolicy(backups_enabled=False),
            ),
        )
        manager.register_connector(
            db,
            principal=_principal(t["u_oa"].id),
            config=DbTargetConfig(
                connector_id="conn-hardened",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                dialect="sqlite",
                target_name="hardened-prod.sqlite3",
                sqlite_path=str(hardened_db_path),
                require_encryption_at_rest=False,
                backup_policy=DbBackupPolicy(
                    backups_enabled=True,
                    backup_encrypted=True,
                    last_backup_at=datetime.now(timezone.utc) - timedelta(hours=1),
                    max_backup_age_hours=24,
                    restore_tested_at=datetime.now(timezone.utc) - timedelta(days=2),
                    backup_dir=str(backup_dir),
                ),
            ),
        )

        adapter = DatabaseAssuranceAdapter()
        reg_e16 = _active_registry(tmp_path, "E16")

        # Cross-tenant execution returns NOT_VERIFIED, never Pass
        cross_res = adapter.execute_canonical(
            db,
            manager=manager,
            principal=_principal(t["u_sec_b"].id),
            connector_id="conn-insecure",
            organization_id=t["org_a"].id,
            project_id=t["proj_a"].id,
            scan_id="scan-cross",
            asset_id="db-a",
            registry=reg_e16,
        )
        assert cross_res.evidence_state == EvidenceState.NOT_VERIFIED

        # Authorized scan on insecure SQLite DB
        res_bad = adapter.execute_canonical(
            db,
            manager=manager,
            principal=_principal(t["u_sec_a"].id),
            connector_id="conn-insecure",
            organization_id=t["org_a"].id,
            project_id=t["proj_a"].id,
            scan_id="scan-bad-1",
            asset_id="db-insecure",
            registry=reg_e16,
        )
        assert res_bad.evidence_state == EvidenceState.FAIL
        bad_rules = {f.rule_id for f in res_bad.findings}
        assert "db-config-sqlite-foreign-keys-disabled" in bad_rules
        assert "db-config-sqlite-secure-delete-disabled" in bad_rules
        assert "db-schema-plaintext-password-column" in bad_rules
        assert "db-schema-unencrypted-pii-column" in bad_rules
        assert "db-permission-missing-tenant-isolation-column" in bad_rules
        assert "db-encryption-sqlite-unencrypted-at-rest" in bad_rules
        assert "db-backup-disabled" in bad_rules
        assert check_provenance_coverage(res_bad.findings).coverage_ratio == 1.0
        # Raw PII/password values from rows are never extracted
        assert_no_raw_secret(res_bad.model_dump(mode="json"), "plain123")
        assert_no_raw_secret(res_bad.model_dump(mode="json"), "123456789012")

        # Authorized scan on hardened SQLite DB
        res_good = adapter.execute_canonical(
            db,
            manager=manager,
            principal=_principal(t["u_sec_a"].id),
            connector_id="conn-hardened",
            organization_id=t["org_a"].id,
            project_id=t["proj_a"].id,
            scan_id="scan-good-1",
            asset_id="db-hardened",
            registry=reg_e16,
        )
        obs_rules = {o.rule_id for o in res_good.observations}
        assert "pass-db-backup-encrypted" in obs_rules
        assert "pass-db-backup-restore-tested" in obs_rules
        assert "pass-db-permission-readonly-connector" in obs_rules
        assert "db-schema-plaintext-password-column" not in {f.rule_id for f in res_good.findings}
        assert "db-permission-missing-tenant-isolation-column" not in {f.rule_id for f in res_good.findings}
    finally:
        db.close()
        engine.dispose()


def test_postgres_readonly_connector_and_assurance_checks(tmp_path: Path, monkeypatch) -> None:
    engine, Session = _sqlite_platform_db(tmp_path)
    try:
        db = Session()
        t = _seed_tenants(db)
        monkeypatch.setattr("app.authorization.engine.execution_capabilities", lambda: {"runtime_database": "AVAILABLE"})

        class _FakePgCursor:
            def __init__(self):
                self._rows = []
                self.description = []

            def execute(self, sql: str):
                s = sql.upper()
                if s.startswith("SHOW SSL"):
                    self.description = [("ssl",)]
                    self._rows = [("off",)]
                elif s.startswith("SHOW PASSWORD_ENCRYPTION"):
                    self.description = [("password_encryption",)]
                    self._rows = [("md5",)]
                elif "ROLE_TABLE_GRANTS" in s:
                    self.description = [("grantee",), ("table_schema",), ("table_name",), ("privilege_type",)]
                    self._rows = [("PUBLIC", "public", "invoices", "SELECT")]
                elif "PG_TABLES" in s:
                    self.description = [("schemaname",), ("tablename",), ("rowsecurity",)]
                    self._rows = [("public", "invoices", False)]
                else:
                    self.description = []
                    self._rows = []

            def fetchall(self):
                return self._rows

            def close(self):
                pass

        class _FakePgConn:
            def cursor(self):
                return _FakePgCursor()
            def close(self):
                pass

        manager = AuthorizedDbConnectorManager()
        manager.register_connector(
            db,
            principal=_principal(t["u_oa"].id),
            config=DbTargetConfig(
                connector_id="conn-pg-1",
                organization_id=t["org_a"].id,
                project_id=t["proj_a"].id,
                dialect="postgresql",
                target_name="prod-postgres",
                dsn="postgresql://readonly_audit:PgSup3rSecret99@db.example.com:5432/app",
                backup_policy=DbBackupPolicy(backups_enabled=True, backup_encrypted=False),
            ),
        )

        adapter = DatabaseAssuranceAdapter()
        reg_e16 = _active_registry(tmp_path, "E16")
        res = adapter.execute_canonical(
            db,
            manager=manager,
            principal=_principal(t["u_sec_a"].id),
            connector_id="conn-pg-1",
            organization_id=t["org_a"].id,
            project_id=t["proj_a"].id,
            scan_id="scan-pg-1",
            asset_id="pg-prod",
            registry=reg_e16,
            connection_factory=_FakePgConn,
        )
        assert res.evidence_state == EvidenceState.FAIL
        rule_ids = {f.rule_id for f in res.findings}
        assert "db-encryption-postgres-ssl-disabled" in rule_ids
        assert "db-config-postgres-weak-password-encryption" in rule_ids
        assert "db-permission-postgres-public-grant" in rule_ids
        assert "db-permission-postgres-rls-disabled" in rule_ids
        assert "db-backup-unencrypted" in rule_ids
        assert_no_raw_secret(res.model_dump(mode="json"), "PgSup3rSecret99")

        # Connection timeout during PostgreSQL check -> EvidenceState.ERROR
        def _timeout_pg():
            raise TimeoutError("PostgreSQL statement_timeout exceeded with PgSup3rSecret99")

        res_to = adapter.execute_canonical(
            db,
            manager=manager,
            principal=_principal(t["u_sec_a"].id),
            connector_id="conn-pg-1",
            organization_id=t["org_a"].id,
            project_id=t["proj_a"].id,
            scan_id="scan-pg-to",
            asset_id="pg-prod",
            registry=reg_e16,
            connection_factory=_timeout_pg,
        )
        assert res_to.evidence_state == EvidenceState.ERROR
        assert_no_raw_secret(res_to.model_dump(mode="json"), "PgSup3rSecret99")
    finally:
        db.close()
        engine.dispose()


def test_e09_and_e21_end_to_end_against_live_fastapi_fixture(tmp_path: Path) -> None:
    app = FastAPI(title="Conforming Demo API", version="1.0.0")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/orders")
    def create_order(payload: _DemoOrderIn):
        if payload.item_id <= 0:
            raise HTTPException(status_code=422, detail="item_id must be positive")
        return {"order_id": 100 + payload.item_id}

    tc = TestClient(app)
    client_fn = lambda method, path_or_url, params=None, json_body=None, headers=None, **kw: tc.request(  # noqa: E731
        method,
        path_or_url if path_or_url.startswith("/") else "/" + path_or_url.split("://", 1)[-1].split("/", 1)[-1],
        params=params,
        json=json_body,
        headers=headers,
    )

    openapi_spec = app.openapi()
    reg_e09 = _active_registry(tmp_path, "E09")
    reg_e21 = _active_registry(tmp_path, "E21")

    res_e09 = SchemathesisAdapter().execute_canonical(
        base_url="http://127.0.0.1:8000",
        target_verified=True,
        consent_recorded=True,
        openapi_spec=openapi_spec,
        client_fn=client_fn,
        registry=reg_e09,
        allow_loopback_fixture=True,
        organization_id="org-int",
        project_id="proj-int",
        scan_id="scan-e09",
        asset_id="api-demo",
    )
    assert res_e09.evidence_state == EvidenceState.PASS
    assert any(o.rule_id == "pass-api-contract-conformance" for o in res_e09.observations)
    assert any(o.rule_id == "pass-api-negative-fuzz-rejected" for o in res_e09.observations)

    postman_collection = {
        "info": {"name": "Demo API"},
        "item": [
            {"name": "Health Check", "expected_status": 200, "request": {"method": "GET", "url": {"path": ["health"]}}},
            {
                "name": "Create Order Valid",
                "expected_status": 200,
                "request": {
                    "method": "POST",
                    "url": {"path": ["orders"]},
                    "body": {"mode": "raw", "raw": '{"item_id": 7}'},
                },
            },
        ],
    }
    res_newman = NewmanAdapter().execute_canonical(
        base_url="http://127.0.0.1:8000",
        target_verified=True,
        consent_recorded=True,
        collection=postman_collection,
        client_fn=client_fn,
        registry=reg_e09,
        allow_loopback_fixture=True,
        organization_id="org-int",
        project_id="proj-int",
        scan_id="scan-newman",
        asset_id="api-demo",
    )
    assert res_newman.evidence_state == EvidenceState.PASS

    res_e21 = ExternalServiceHealthAdapter().execute_canonical(
        services=[
            ExternalServiceSpec(
                service_id="demo-health",
                name="Demo API Health",
                health_url="http://127.0.0.1:8000/health",
                require_tls=False,
                required_json_keys=["status"],
            )
        ],
        client_fn=client_fn,
        registry=reg_e21,
        target_verified=True,
        consent_recorded=True,
        allow_loopback_fixture=True,
        organization_id="org-int",
        project_id="proj-int",
        scan_id="scan-e21",
        asset_id="api-demo",
    )
    assert res_e21.evidence_state == EvidenceState.PASS
