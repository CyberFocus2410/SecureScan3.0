"""Exercise actual Alembic revisions against a disposable SQLite database."""
from pathlib import Path
import os

import pytest

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from app.core.db import Base
import app.models  # Register mapped tables.


def test_sqlite_upgrade_downgrade_and_repository_grant_backfill(tmp_path):
    backend = Path(__file__).resolve().parents[2]
    config = Config(str(backend / "alembic.ini"))
    config.set_main_option("script_location", str(backend / "migrations"))
    url = "sqlite:///" + (tmp_path / "migrations.db").as_posix()
    config.set_main_option("sqlalchemy.url", url)
    engine = create_engine(url)
    try:
        command.upgrade(config, "004_add_finding_lifecycle_columns")
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO repositories "
                "(id, github_owner, github_repo, canonical_url, default_branch, created_at) "
                "VALUES ('r', 'example', 'repo', 'https://github.com/example/repo', 'main', CURRENT_TIMESTAMP)"
            ))
            conn.execute(text(
                "INSERT INTO audits (id, repository_id, session_id, scopes, status, current_stage, created_at) "
                "VALUES ('a', 'r', 's', '[]', 'QUEUED', 'QUEUED', CURRENT_TIMESTAMP)"
            ))

        command.upgrade(config, "head")
        inspector = inspect(engine)
        assert set(inspector.get_table_names()) - {"alembic_version"} == set(Base.metadata.tables)
        target_fk, = [fk for fk in inspector.get_foreign_keys("audits") if fk["constrained_columns"] == ["target_id"]]
        assert target_fk["referred_table"] == "targets"
        assert target_fk["options"]["ondelete"] == "SET NULL"
        for name, table in Base.metadata.tables.items():
            assert {column["name"] for column in inspector.get_columns(name)} == set(table.columns.keys())
        with engine.connect() as conn:
            assert conn.execute(text("SELECT repository_id, session_id FROM repository_access")).all() == [("r", "s")]

        command.downgrade(config, "004_add_finding_lifecycle_columns")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT id FROM audits")).scalar_one() == "a"
        command.downgrade(config, "base")
        assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
        command.upgrade(config, "head")
        assert "repository_access" in inspect(engine).get_table_names()
    finally:
        engine.dispose()


def test_incompatible_downgrade_is_atomic(tmp_path):
    """Use the same assertion set for SQLite and an explicitly supplied disposable PostgreSQL DB."""
    import os

    backend = Path(__file__).resolve().parents[2]
    postgres_url = os.environ.get("SECURESCAN_PHASE015_DISPOSABLE_POSTGRES")
    urls = ["sqlite:///" + (tmp_path / "rollback.db").as_posix()]
    if postgres_url:
        urls.append(postgres_url)

    for url in urls:
        config = Config(str(backend / "alembic.ini"))
        config.set_main_option("script_location", str(backend / "migrations"))
        config.set_main_option("sqlalchemy.url", url)
        engine = create_engine(url)
        try:
            assert not inspect(engine).get_table_names(), "Expected an empty disposable database"
            command.upgrade(config, "head")
            with engine.begin() as conn:
                for repo, session in (("r1", "s1"), ("r2", "s2")):
                    conn.execute(text(
                        "INSERT INTO repositories (id, github_owner, github_repo, canonical_url, default_branch, created_at) "
                        "VALUES (:repo, 'example', 'repo', 'https://github.com/example/repo', 'main', CURRENT_TIMESTAMP)"
                    ), {"repo": repo})
                    conn.execute(text("INSERT INTO repository_access VALUES (:repo, :session)"), {"repo": repo, "session": session})
                conn.execute(text(
                    "INSERT INTO audits (id, repository_id, session_id, scopes, status, current_stage, created_at) "
                    "VALUES ('a', 'r1', 's1', '[]', 'COMPLETED', 'COMPLETED', CURRENT_TIMESTAMP)"
                ))
                conn.execute(text(
                    "INSERT INTO report_artifacts (id, audit_id, format, status, safe_storage_key, created_at, expires_at, evidence_revision) "
                    "VALUES ('p', 'a', 'json', 'COMPLETED', 'fixture.json', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'historical')"
                ))
            def snapshot():
                inspector = inspect(engine)
                return {name: (
                    inspector.get_columns(name), inspector.get_indexes(name),
                    inspector.get_foreign_keys(name), inspector.get_unique_constraints(name),
                ) for name in inspector.get_table_names()}
            before = snapshot()
            assert {item["name"] for item in inspect(engine).get_indexes("evidence")} >= {
                "ix_evidence_finding_id", "ix_evidence_control_result_id",
            }
            with pytest.raises(RuntimeError, match="global URL uniqueness"):
                command.downgrade(config, "005_repository_access")
            after = snapshot()
            for table, (columns, indexes, fks, constraints) in before.items():
                # SQLAlchemy type objects compare by identity across inspector calls.
                current_columns, current_indexes, current_fks, current_constraints = after[table]
                assert [dict(col, type=str(col["type"])) for col in columns] == [
                    dict(col, type=str(col["type"])) for col in current_columns
                ]
                assert (indexes, fks, constraints) == (current_indexes, current_fks, current_constraints)
            assert before.keys() == after.keys()
            with engine.connect() as conn:
                assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "015_universal_evidence_engine"
                assert conn.execute(text("SELECT id FROM repositories ORDER BY id")).scalars().all() == ["r1", "r2"]
                assert conn.execute(text("SELECT repository_id, session_id FROM repository_access ORDER BY repository_id")).all() == [
                    ("r1", "s1"), ("r2", "s2"),
                ]
                assert conn.execute(text("SELECT safe_storage_key, evidence_revision FROM report_artifacts")).one() == (
                    "fixture.json", "historical",
                )
            assert any(fk["referred_table"] == "targets" for fk in inspect(engine).get_foreign_keys("audits"))
            command.downgrade(config, "007_audit_target_fk")
            command.upgrade(config, "head")
            assert len(inspect(engine).get_indexes("evidence")) == len(before["evidence"][1])
        finally:
            engine.dispose()


def test_offline_migrations_cannot_bypass_data_checks():
    backend = Path(__file__).resolve().parents[2]
    config = Config(str(backend / "alembic.ini"))
    config.set_main_option("script_location", str(backend / "migrations"))
    with pytest.raises(RuntimeError, match="Offline migrations are unsupported"):
        command.downgrade(config, "008_evidence_indexes:005_repository_access", sql=True)


def test_sbom_scope_upgrade_and_safe_downgrade(tmp_path):
    backend = Path(__file__).resolve().parents[2]
    urls = ["sqlite:///" + (tmp_path / "sbom.db").as_posix()]
    if postgres := os.environ.get("SECURESCAN_PHASE015_SCOPE_POSTGRES"):
        urls.append(postgres)
    for url in urls:
        config = Config(str(backend / "alembic.ini"))
        config.set_main_option("script_location", str(backend / "migrations"))
        config.set_main_option("sqlalchemy.url", url)
        engine = create_engine(url)
        try:
            assert not inspect(engine).get_table_names()
            command.upgrade(config, "008_evidence_indexes")
            with engine.begin() as conn:
                conn.execute(text("INSERT INTO repositories "
                                  "(id, github_owner, github_repo, canonical_url, default_branch, created_at) "
                                  "VALUES ('r', 'fixture', 'npm', 'https://example.org/npm', 'main', CURRENT_TIMESTAMP)"))
                conn.execute(text("INSERT INTO audits "
                                  "(id, repository_id, session_id, scopes, status, current_stage, created_at) "
                                  "VALUES ('a', 'r', 'fixture', '[]', 'COMPLETED', 'COMPLETED', CURRENT_TIMESTAMP)"))
                conn.execute(text("INSERT INTO sbom_components "
                                  "(id, audit_id, name, version, ecosystem, is_direct, vulnerabilities_count, created_at) "
                                  "VALUES ('c', 'a', 'alpha', '1.0.0', 'npm', true, 3, CURRENT_TIMESTAMP)"))
            old = inspect(engine)
            indexes = old.get_indexes("sbom_components"), old.get_indexes("evidence")
            foreign_keys = old.get_foreign_keys("sbom_components")
            command.upgrade(config, "head")
            with engine.connect() as conn:
                assert conn.execute(text("SELECT audit_id, name, version, vulnerabilities_count, scope, depth "
                                         "FROM sbom_components")).one() == ("a", "alpha", "1.0.0", 3, None, None)
            command.downgrade(config, "008_evidence_indexes")
            assert "scope" not in {c["name"] for c in inspect(engine).get_columns("sbom_components")}
            command.upgrade(config, "head")
            for scope in ("prod", "dev", "optional"):
                with engine.begin() as conn:
                    conn.execute(text("UPDATE sbom_components SET scope=:scope, depth=1 WHERE id='c'"), {"scope": scope})
                    assert conn.execute(text("SELECT scope, depth FROM sbom_components")).one() == (scope, 1)
            with pytest.raises(IntegrityError):
                with engine.begin() as conn:
                    conn.execute(text("UPDATE sbom_components SET scope='unsupported'"))
            with pytest.raises(RuntimeError, match="discard validated SBOM"):
                command.downgrade(config, "008_evidence_indexes")
            with engine.connect() as conn:
                assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "015_universal_evidence_engine"
                assert conn.execute(text("SELECT audit_id, scope, depth, vulnerabilities_count "
                                         "FROM sbom_components")).one() == ("a", "optional", 1, 3)
            current = inspect(engine)
            assert (current.get_indexes("sbom_components"), current.get_indexes("evidence")) == indexes
            assert current.get_foreign_keys("sbom_components") == foreign_keys
        finally:
            engine.dispose()
