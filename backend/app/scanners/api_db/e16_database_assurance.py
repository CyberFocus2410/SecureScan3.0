"""E16 — Strictly Read-Only Database Assurance & Tenant-Isolated Connector Framework (WO-09).

Security guarantees:
- NO write capability exists in DB connectors (no execute/insert/update/delete/ddl/grant/revoke methods).
- Dual-layer read-only enforcement:
  1. `validate_readonly_sql()` rejects any multi-statement, comment-obfuscated, assignment PRAGMA,
     or non-read-only keyword (INSERT, UPDATE, DELETE, DROP, ALTER, CREATE, TRUNCATE, GRANT, REVOKE, etc.).
  2. Driver-level read-only session (`sqlite3` URI `mode=ro` + `PRAGMA query_only = ON`;
     PostgreSQL `readonly=True`, `autocommit=True`, `statement_timeout`).
- Strict tenant isolation via central `require_authorized()` (`403`/`404` default deny).
- Short-lived, narrowly-scoped read-only credentials (`db:readonly`) via WO-03 `ScopedCredentialProvider`.
- Real read-only configuration, permission, encryption, and backup checks for SQLite & PostgreSQL.
"""
from __future__ import annotations

import os
import re
import sqlite3
import stat
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Literal
from urllib.parse import quote, urlparse
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission
from app.core.domain_enums import EvidenceTier
from app.core.safe_fetch import assert_safe_target_url
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.credentials import (
    LocalDevScopedCredentialProvider,
    ScopedCredential,
    ScopedCredentialProvider,
)
from app.execution.engine_registry import EngineRegistry
from app.scanners.api_db.base import ApiDbExecutionResult, BaseApiDbAdapter

ALLOWED_READONLY_FIRST_TOKENS: frozenset[str] = frozenset(
    {"SELECT", "PRAGMA", "SHOW", "EXPLAIN", "WITH"}
)

FORBIDDEN_SQL_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "REPLACE",
        "MERGE",
        "UPSERT",
        "ATTACH",
        "DETACH",
        "VACUUM",
        "REINDEX",
        "ANALYZE",
        "EXEC",
        "EXECUTE",
        "CALL",
        "DO",
        "COPY",
        "SET",
        "LOCK",
        "UNLOCK",
        "RENAME",
        "COMMENT",
        "CLUSTER",
        "REFRESH",
        "LOAD",
        "IMPORT",
        "EXPORT",
        "SAVEPOINT",
        "RELEASE",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "START",
        "PREPARE",
        "DEALLOCATE",
    }
)

FORBIDDEN_SQL_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "lo_export",
        "lo_import",
        "lo_unlink",
        "dblink_exec",
        "set_config",
        "load_extension",
        "fts3_tokenizer",
    }
)

ALLOWED_READONLY_PRAGMAS: frozenset[str] = frozenset(
    {
        "table_info",
        "table_xinfo",
        "index_list",
        "index_info",
        "foreign_key_list",
        "database_list",
        "journal_mode",
        "foreign_keys",
        "encoding",
        "page_size",
        "auto_vacuum",
        "secure_delete",
        "cipher_version",
        "user_version",
        "integrity_check",
        "quick_check",
        "compile_options",
        "collation_list",
        "function_list",
        "module_list",
        "pragma_list",
        "query_only",
    }
)

_SENSITIVE_PII_COLUMNS = frozenset(
    {
        "aadhaar",
        "aadhaar_number",
        "aadhar",
        "pan",
        "pan_number",
        "ssn",
        "social_security",
        "passport",
        "passport_number",
        "credit_card",
        "card_number",
        "cvv",
        "cvv2",
        "bank_account",
        "iban",
    }
)

_PLAINTEXT_PASSWORD_COLUMNS = frozenset({"password", "passwd", "pwd", "raw_password", "user_password"})
_TENANT_ENTITY_HINTS = ("user", "order", "invoice", "payment", "document", "account", "customer")
_TENANT_ISOLATION_COLUMNS = frozenset(
    {"organization_id", "org_id", "tenant_id", "user_id", "owner_id", "account_id"}
)

_SQL_WORD_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ReadOnlySqlViolationError(PermissionError):
    """Raised whenever any write, DDL, DML, multi-statement, or unsafe SQL is attempted."""


class ConnectorAccessError(PermissionError):
    """Raised on tenant/authorization/credential denial for DB connectors."""

    def __init__(self, message: str, *, status_code: int = 403, reason_code: str = "ACCESS_DENIED") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.reason_code = reason_code


def _strip_comments_and_literals(sql: str) -> str:
    """Strip SQL comments and quoted literals safely for structural keyword inspection."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        # Line comment --
        if ch == "-" and nxt == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise ReadOnlySqlViolationError("Unterminated SQL block comment is prohibited.")
            i = end + 2
            out.append(" ")
            continue
        # Single-quoted literal '...'
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                raise ReadOnlySqlViolationError("Unterminated SQL string literal is prohibited.")
            out.append(" ' ' ")
            continue
        # Double-quoted identifier "..."
        if ch == '"':
            i += 1
            closed = False
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                raise ReadOnlySqlViolationError("Unterminated SQL identifier quote is prohibited.")
            out.append(" ident ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def validate_readonly_sql(sql: str) -> str:
    """Strictly validate that a SQL query is a single, read-only statement.

    Raises ReadOnlySqlViolationError for any write/DDL/DML, multi-statement,
    assignment PRAGMA, or dangerous system function.
    """
    if not isinstance(sql, str) or not sql.strip():
        raise ReadOnlySqlViolationError("SQL query must be a non-empty string.")
    if "\x00" in sql:
        raise ReadOnlySqlViolationError("Null byte in SQL query is prohibited.")

    stripped_original = sql.strip()
    skeleton = _strip_comments_and_literals(stripped_original).strip()
    if not skeleton:
        raise ReadOnlySqlViolationError("SQL query contains no executable tokens.")

    # Allow at most a single optional trailing semicolon
    if skeleton.endswith(";"):
        skeleton_body = skeleton[:-1].strip()
    else:
        skeleton_body = skeleton

    if ";" in skeleton_body:
        raise ReadOnlySqlViolationError("Multi-statement SQL queries are strictly prohibited.")
    if not skeleton_body:
        raise ReadOnlySqlViolationError("Empty SQL statement is prohibited.")

    words = [w.upper() for w in _SQL_WORD_RE.findall(skeleton_body)]
    if not words:
        raise ReadOnlySqlViolationError("No valid SQL command found.")

    first_tok = words[0]
    if first_tok not in ALLOWED_READONLY_FIRST_TOKENS:
        raise ReadOnlySqlViolationError(
            f"SQL command '{first_tok}' is prohibited in read-only DB connector (allowed: {sorted(ALLOWED_READONLY_FIRST_TOKENS)})."
        )

    for word in words:
        if word in FORBIDDEN_SQL_KEYWORDS:
            raise ReadOnlySqlViolationError(
                f"Forbidden SQL keyword '{word}' rejected by read-only SQL guard."
            )
        if word.lower() in FORBIDDEN_SQL_FUNCTIONS:
            raise ReadOnlySqlViolationError(
                f"Forbidden SQL function '{word}' rejected by read-only SQL guard."
            )

    if first_tok == "PRAGMA":
        if "=" in skeleton_body:
            raise ReadOnlySqlViolationError("Mutating PRAGMA assignment ('=') is strictly prohibited.")
        if len(words) < 2 or words[1].lower() not in ALLOWED_READONLY_PRAGMAS:
            pragma_name = words[1] if len(words) >= 2 else "<missing>"
            raise ReadOnlySqlViolationError(
                f"PRAGMA '{pragma_name}' is not in the read-only PRAGMA allowlist."
            )

    return stripped_original


class BaseReadOnlyDbConnector(ABC):
    """Strictly read-only DB connector surface. NO write/DDL/DML capability exists."""

    @property
    @abstractmethod
    def dialect(self) -> Literal["sqlite", "postgresql"]:
        """Return database dialect identifier."""

    @property
    def is_readonly(self) -> bool:
        return True

    @abstractmethod
    def query_readonly(
        self,
        sql: str,
        params: tuple[Any, ...] | dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a strictly validated read-only SQL query and return row dictionaries."""

    @abstractmethod
    def close(self) -> None:
        """Close the underlying read-only database connection."""

    def __enter__(self) -> "BaseReadOnlyDbConnector":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class SqliteReadOnlyConnector(BaseReadOnlyDbConnector):
    """Read-only SQLite connector backed by URI mode=ro and PRAGMA query_only=ON."""

    def __init__(self, db_path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        resolved = Path(db_path).resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"SQLite database file not found: {resolved.name}")
        self._path = resolved
        uri = f"file:{quote(resolved.as_posix(), safe='/:')}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True, timeout=timeout_seconds)
        self._conn.row_factory = sqlite3.Row
        # Enforce read-only at the SQLite C-engine boundary as defense-in-depth
        cur = self._conn.cursor()
        try:
            cur.execute("PRAGMA query_only = ON")
        finally:
            cur.close()
        self._closed = False

    @property
    def dialect(self) -> Literal["sqlite", "postgresql"]:
        return "sqlite"

    @property
    def db_path(self) -> Path:
        return self._path

    def query_readonly(
        self,
        sql: str,
        params: tuple[Any, ...] | dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        if self._closed:
            raise RuntimeError("Read-only SQLite connector is closed.")
        validated_sql = validate_readonly_sql(sql)
        cur = self._conn.cursor()
        try:
            if params is None:
                cur.execute(validated_sql)
            else:
                cur.execute(validated_sql, params)
            rows = cur.fetchall()
            return [dict(r) for r in rows]
        finally:
            cur.close()

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True


class PostgresReadOnlyConnector(BaseReadOnlyDbConnector):
    """Read-only PostgreSQL connector enforcing readonly=True and statement_timeout."""

    def __init__(
        self,
        dsn: str | None = None,
        *,
        connection_factory: Callable[[], Any] | None = None,
        statement_timeout_ms: int = 5000,
        allow_private_network: bool = False,
    ) -> None:
        self._closed = False
        if connection_factory is not None:
            self._conn = connection_factory()
        else:
            if not dsn:
                raise ValueError("PostgreSQL read-only connector requires a DSN or connection_factory.")
            if not allow_private_network:
                parsed = urlparse(dsn)
                if parsed.hostname:
                    assert_safe_target_url(f"https://{parsed.hostname}")
            import psycopg2  # noqa: PLC0415

            safe_timeout = max(500, min(int(statement_timeout_ms), 15000))
            self._conn = psycopg2.connect(
                dsn,
                connect_timeout=5,
                options=f"-c default_transaction_read_only=on -c statement_timeout={safe_timeout}",
            )
            if hasattr(self._conn, "set_session"):
                self._conn.set_session(readonly=True, autocommit=True)

    @property
    def dialect(self) -> Literal["sqlite", "postgresql"]:
        return "postgresql"

    def query_readonly(
        self,
        sql: str,
        params: tuple[Any, ...] | dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        if self._closed:
            raise RuntimeError("Read-only PostgreSQL connector is closed.")
        validated_sql = validate_readonly_sql(sql)
        cur = self._conn.cursor()
        try:
            if params is None:
                cur.execute(validated_sql)
            else:
                cur.execute(validated_sql, params)
            if cur.description is None:
                return []
            cols = [desc[0] for desc in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        finally:
            cur.close()

    def close(self) -> None:
        if not self._closed:
            self._conn.close()
            self._closed = True


class DbBackupPolicy(BaseModel):
    """Declared backup & restore verification metadata for E16 assurance checks."""

    model_config = ConfigDict(extra="forbid")

    backups_enabled: bool = False
    backup_encrypted: bool = False
    last_backup_at: datetime | None = None
    max_backup_age_hours: int = Field(default=24, ge=1, le=8760)
    restore_tested_at: datetime | None = None
    backup_dir: str | None = None


class DbTargetConfig(BaseModel):
    """Tenant-scoped read-only DB target descriptor."""

    model_config = ConfigDict(extra="forbid")

    connector_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    dialect: Literal["sqlite", "postgresql"]
    target_name: str = Field(..., min_length=1)
    sqlite_path: str | None = None
    dsn: str | None = None
    require_encryption_at_rest: bool = True
    allow_private_network: bool = False
    backup_policy: DbBackupPolicy = Field(default_factory=DbBackupPolicy)
    target_verified: bool = True
    consent_recorded: bool = True


class AuthorizedDbConnectorManager:
    """Tenant-isolated DB connector registry enforcing require_authorized() and short-lived credentials."""

    def __init__(self, credential_provider: ScopedCredentialProvider | None = None) -> None:
        self._configs: dict[str, DbTargetConfig] = {}
        self._creds = credential_provider or LocalDevScopedCredentialProvider()

    def register_connector(
        self,
        db: Session,
        *,
        principal: AuthenticatedPrincipal | None,
        config: DbTargetConfig,
        not_found_on_deny: bool = True,
    ) -> DbTargetConfig:
        """Register a tenant-owned read-only DB connector after verifying tenant admin authorization."""
        if principal is None:
            raise ConnectorAccessError(
                "Authentication required to register database connector.",
                status_code=404 if not_found_on_deny else 403,
                reason_code="UNAUTHENTICATED",
            )
        try:
            require_authorized(
                db,
                AuthorizationRequest(
                    principal=principal,
                    permission=Permission.PROJECT_ADMIN,
                    organization_id=config.organization_id,
                    project_id=config.project_id,
                    resource_type="db_connector",
                    resource_id=config.connector_id,
                ),
                record_audit=True,
                not_found_on_deny=not_found_on_deny,
            )
        except AuthorizationDeniedError as exc:
            raise ConnectorAccessError(
                exc.decision.reason,
                status_code=exc.status_code,
                reason_code=exc.decision.reason_code,
            ) from exc
        self._configs[config.connector_id] = config
        return config

    def register_fixture_connector(self, config: DbTargetConfig) -> DbTargetConfig:
        """Register a test/fixture connector config in memory (reads still enforce require_authorized)."""
        self._configs[config.connector_id] = config
        return config

    def authorize_connector_access(
        self,
        db: Session,
        *,
        principal: AuthenticatedPrincipal | None,
        connector_id: str,
        organization_id: str,
        project_id: str,
        permission: Permission = Permission.ASSESSMENT_READ,
        not_found_on_deny: bool = True,
    ) -> DbTargetConfig:
        """Default-deny authorization & strict tenant isolation check for a DB connector."""
        if principal is None or not organization_id or not project_id:
            raise ConnectorAccessError(
                "Resource not found." if not_found_on_deny else "Access denied.",
                status_code=404 if not_found_on_deny else 403,
                reason_code="UNAUTHENTICATED_OR_MISSING_SCOPE",
            )

        cfg = self._configs.get(connector_id)
        if cfg is None:
            # Fail closed with 404/403 without leaking existence
            raise ConnectorAccessError(
                "Resource not found." if not_found_on_deny else "Connector access denied.",
                status_code=404 if not_found_on_deny else 403,
                reason_code="CONNECTOR_NOT_FOUND",
            )

        # Reject cross-tenant requests even if caller supplied their own org_id with another tenant's connector_id
        if cfg.organization_id != organization_id or cfg.project_id != project_id:
            raise ConnectorAccessError(
                "Resource not found." if not_found_on_deny else "Cross-tenant connector access denied.",
                status_code=404 if not_found_on_deny else 403,
                reason_code="CROSS_TENANT_DENIED",
            )

        try:
            require_authorized(
                db,
                AuthorizationRequest(
                    principal=principal,
                    permission=permission,
                    organization_id=cfg.organization_id,
                    project_id=cfg.project_id,
                    resource_type="db_connector",
                    resource_id=connector_id,
                ),
                record_audit=True,
                not_found_on_deny=not_found_on_deny,
            )
        except AuthorizationDeniedError as exc:
            raise ConnectorAccessError(
                "Resource not found." if not_found_on_deny else exc.decision.reason,
                status_code=exc.status_code,
                reason_code=exc.decision.reason_code,
            ) from exc

        return cfg

    def open_readonly_connector(
        self,
        db: Session,
        *,
        principal: AuthenticatedPrincipal | None,
        connector_id: str,
        organization_id: str,
        project_id: str,
        scan_id: str,
        permission: Permission = Permission.ASSESSMENT_READ,
        not_found_on_deny: bool = True,
        ttl_seconds: int = 300,
        connection_factory: Callable[[], Any] | None = None,
    ) -> tuple[DbTargetConfig, BaseReadOnlyDbConnector, ScopedCredential]:
        """Authorize caller, issue & verify short-lived db:readonly credential, and open read-only connector."""
        cfg = self.authorize_connector_access(
            db,
            principal=principal,
            connector_id=connector_id,
            organization_id=organization_id,
            project_id=project_id,
            permission=permission,
            not_found_on_deny=not_found_on_deny,
        )

        cred = self._creds.issue(
            tenant_id=cfg.organization_id,
            job_id=scan_id,
            scopes=("db:readonly", f"connector:{connector_id}"),
            ttl_seconds=ttl_seconds,
        )
        if not self._creds.verify(
            cred.token,
            expected_tenant_id=cfg.organization_id,
            expected_job_id=scan_id,
            required_scope="db:readonly",
        ):
            raise ConnectorAccessError(
                "Short-lived read-only DB credential failed verification.",
                status_code=403,
                reason_code="CREDENTIAL_VERIFICATION_FAILED",
            )

        if cfg.dialect == "sqlite":
            if not cfg.sqlite_path:
                raise ValueError("SQLite connector config missing 'sqlite_path'.")
            connector: BaseReadOnlyDbConnector = SqliteReadOnlyConnector(cfg.sqlite_path)
        else:
            connector = PostgresReadOnlyConnector(
                cfg.dsn,
                connection_factory=connection_factory,
                allow_private_network=cfg.allow_private_network,
            )

        return cfg, connector, cred

    def revoke_scan_credentials(self, scan_id: str) -> None:
        self._creds.revoke_job_credentials(scan_id)


class DatabaseAssuranceAdapter(BaseApiDbAdapter):
    """E16 strictly read-only Database Assurance engine adapter (SQLite & PostgreSQL)."""

    engine_id = "E16"
    tool_name = "db_assurance"
    version = "1.0.0"
    timeout_seconds = 60
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e16_readonly_db_assurance"

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected E16 database assurance JSON object.")
        if "records" not in payload or not isinstance(payload["records"], list):
            raise ValueError("Expected E16 payload with 'records' list.")
        return list(payload["records"])

    @staticmethod
    def _evaluate_backup_policy(cfg: DbTargetConfig) -> list[dict[str, Any]]:
        policy = cfg.backup_policy
        target_label = cfg.target_name
        records: list[dict[str, Any]] = []

        if not policy.backups_enabled:
            records.append(
                {
                    "rule_id": "db-backup-disabled",
                    "title": f"Automated Database Backups Disabled ({target_label})",
                    "description": "Database backup policy reports backups are disabled, risking irreversible data loss.",
                    "category": "db_backup",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": "backups_enabled=False",
                    "cwe_ids": ["CWE-693"],
                    "owasp_refs": ["A05:2021-Security Misconfiguration"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
            return records

        if not policy.backup_encrypted:
            records.append(
                {
                    "rule_id": "db-backup-unencrypted",
                    "title": f"Database Backups Not Encrypted ({target_label})",
                    "description": "Database backups are enabled but encryption at rest for backups is not enabled.",
                    "category": "db_backup",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": "backup_encrypted=False",
                    "cwe_ids": ["CWE-311"],
                    "owasp_refs": ["A02:2021-Cryptographic Failures"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "pass-db-backup-encrypted",
                    "title": f"Encrypted Database Backups Enabled ({target_label})",
                    "description": "Database backups are enabled with encryption.",
                    "category": "db_backup",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": "backups_enabled=True, backup_encrypted=True",
                    "evidence_state": EvidenceState.PASS,
                }
            )

        now = datetime.now(timezone.utc)
        if policy.last_backup_at is None:
            records.append(
                {
                    "rule_id": "db-backup-missing-recent-snapshot",
                    "title": f"No Recorded Database Backup Snapshot ({target_label})",
                    "description": "Backups are enabled but no completed backup timestamp is recorded.",
                    "category": "db_backup",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "file_path": target_label,
                    "snippet": "last_backup_at=None",
                    "cwe_ids": ["CWE-693"],
                    "evidence_state": EvidenceState.POTENTIAL_GAP,
                }
            )
        else:
            ts = policy.last_backup_at
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if now - ts > timedelta(hours=policy.max_backup_age_hours):
                records.append(
                    {
                        "rule_id": "db-backup-stale",
                        "title": f"Stale Database Backup Beyond RPO Window ({target_label})",
                        "description": f"Last backup exceeded max_backup_age_hours={policy.max_backup_age_hours}.",
                        "category": "db_backup",
                        "severity": "MEDIUM",
                        "confidence": "CONFIRMED",
                        "file_path": target_label,
                        "snippet": f"last_backup_at={ts.isoformat()}",
                        "cwe_ids": ["CWE-693"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )

        if policy.restore_tested_at is None:
            records.append(
                {
                    "rule_id": "db-backup-restore-untested",
                    "title": f"Database Backup Restore Never Verified ({target_label})",
                    "description": "Backup restore verification timestamp is missing.",
                    "category": "db_backup",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "file_path": target_label,
                    "snippet": "restore_tested_at=None",
                    "cwe_ids": ["CWE-693"],
                    "evidence_state": EvidenceState.POTENTIAL_GAP,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "pass-db-backup-restore-tested",
                    "title": f"Database Backup Restore Tested ({target_label})",
                    "description": "Backup restore verification is recorded.",
                    "category": "db_backup",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"restore_tested_at={policy.restore_tested_at.isoformat()}",
                    "evidence_state": EvidenceState.PASS,
                }
            )

        if policy.backup_dir:
            bdir = Path(policy.backup_dir)
            if not bdir.is_dir() or not any(bdir.iterdir()):
                records.append(
                    {
                        "rule_id": "db-backup-directory-empty",
                        "title": f"Database Backup Directory Missing or Empty ({target_label})",
                        "description": "Configured backup directory contains no backup artifacts.",
                        "category": "db_backup",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                        "file_path": target_label,
                        "snippet": "backup_artifacts=0",
                        "cwe_ids": ["CWE-693"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )

        return records

    @staticmethod
    def _run_sqlite_checks(cfg: DbTargetConfig, conn: SqliteReadOnlyConnector) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        target_label = cfg.target_name

        # 1. Config checks (strictly read-only PRAGMAs)
        fk_rows = conn.query_readonly("PRAGMA foreign_keys")
        fk_val = int(list(fk_rows[0].values())[0]) if fk_rows else 0
        if fk_val != 1:
            records.append(
                {
                    "rule_id": "db-config-sqlite-foreign-keys-disabled",
                    "title": f"SQLite Foreign Key Enforcement Disabled ({target_label})",
                    "description": "PRAGMA foreign_keys returned 0; referential integrity constraints are not enforced.",
                    "category": "db_config",
                    "severity": "MEDIUM",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"PRAGMA foreign_keys = {fk_val}",
                    "cwe_ids": ["CWE-20"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "pass-db-config-sqlite-foreign-keys",
                    "title": f"SQLite Foreign Keys Enforced ({target_label})",
                    "description": "PRAGMA foreign_keys is enabled.",
                    "category": "db_config",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": "PRAGMA foreign_keys = 1",
                    "evidence_state": EvidenceState.PASS,
                }
            )

        jm_rows = conn.query_readonly("PRAGMA journal_mode")
        jm_val = str(list(jm_rows[0].values())[0]).lower() if jm_rows else "unknown"
        if jm_val == "off":
            records.append(
                {
                    "rule_id": "db-config-sqlite-journal-off",
                    "title": f"SQLite Rollback Journal Disabled ({target_label})",
                    "description": "PRAGMA journal_mode is OFF, risking database corruption on crash.",
                    "category": "db_config",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"PRAGMA journal_mode = {jm_val}",
                    "cwe_ids": ["CWE-404"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        sd_rows = conn.query_readonly("PRAGMA secure_delete")
        sd_val = int(list(sd_rows[0].values())[0]) if sd_rows else 0
        if sd_val == 0:
            records.append(
                {
                    "rule_id": "db-config-sqlite-secure-delete-disabled",
                    "title": f"SQLite Secure Delete Disabled ({target_label})",
                    "description": "PRAGMA secure_delete is 0; deleted record bytes may persist in unallocated database pages.",
                    "category": "db_config",
                    "severity": "LOW",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": "PRAGMA secure_delete = 0",
                    "cwe_ids": ["CWE-212"],
                    "evidence_state": EvidenceState.POTENTIAL_GAP,
                }
            )

        iq_rows = conn.query_readonly("PRAGMA quick_check(1)")
        iq_val = str(list(iq_rows[0].values())[0]).lower() if iq_rows else "unknown"
        if iq_val != "ok":
            records.append(
                {
                    "rule_id": "db-config-sqlite-integrity-failed",
                    "title": f"SQLite Integrity Check Failed ({target_label})",
                    "description": f"PRAGMA quick_check returned '{iq_val}'.",
                    "category": "db_config",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"quick_check={iq_val}",
                    "cwe_ids": ["CWE-353"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        # 2. Schema / Encryption / Tenant-isolation inspection (read-only)
        tables = conn.query_readonly(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
        has_sensitive_data = False
        for t_row in tables:
            t_name = str(t_row.get("name") or "")
            if not _SAFE_IDENT_RE.match(t_name):
                continue
            cols = conn.query_readonly(f'PRAGMA table_info("{t_name}")')
            col_names = [str(c.get("name") or "").lower() for c in cols]

            for col in col_names:
                if col in _PLAINTEXT_PASSWORD_COLUMNS:
                    has_sensitive_data = True
                    records.append(
                        {
                            "rule_id": "db-schema-plaintext-password-column",
                            "title": f"Plaintext Password Column '{t_name}.{col}' ({target_label})",
                            "description": f"Table '{t_name}' defines unhashed password column '{col}'.",
                            "category": "db_encryption",
                            "severity": "CRITICAL",
                            "confidence": "CONFIRMED",
                            "file_path": f"{target_label}:{t_name}",
                            "snippet": f"{t_name}.{col}",
                            "cwe_ids": ["CWE-256", "CWE-916"],
                            "owasp_refs": ["A07:2021-Identification and Authentication Failures"],
                            "evidence_state": EvidenceState.FAIL,
                        }
                    )
                if any(pii in col for pii in _SENSITIVE_PII_COLUMNS) and not any(
                    sfx in col for sfx in ("_encrypted", "_enc", "_hash")
                ):
                    has_sensitive_data = True
                    records.append(
                        {
                            "rule_id": "db-schema-unencrypted-pii-column",
                            "title": f"Unencrypted Sensitive PII Column '{t_name}.{col}' ({target_label})",
                            "description": f"Table '{t_name}' stores sensitive PII column '{col}' without encryption markers.",
                            "category": "db_encryption",
                            "severity": "HIGH",
                            "confidence": "CONFIRMED",
                            "file_path": f"{target_label}:{t_name}",
                            "snippet": f"{t_name}.{col}",
                            "cwe_ids": ["CWE-311", "CWE-312"],
                            "owasp_refs": ["A02:2021-Cryptographic Failures"],
                            "evidence_state": EvidenceState.FAIL,
                        }
                    )

            if any(hint in t_name.lower() for hint in _TENANT_ENTITY_HINTS):
                if not any(c in _TENANT_ISOLATION_COLUMNS for c in col_names):
                    records.append(
                        {
                            "rule_id": "db-permission-missing-tenant-isolation-column",
                            "title": f"Entity Table '{t_name}' Lacks Tenant/Owner Isolation Column ({target_label})",
                            "description": f"Table '{t_name}' has no organization_id/tenant_id/user_id isolation key.",
                            "category": "db_permission",
                            "severity": "MEDIUM",
                            "confidence": "HIGH",
                            "file_path": f"{target_label}:{t_name}",
                            "snippet": f"table={t_name} cols={col_names[:8]}",
                            "cwe_ids": ["CWE-639"],
                            "owasp_refs": ["A01:2021-Broken Access Control"],
                            "evidence_state": EvidenceState.FAIL,
                        }
                    )

        # 3. At-rest file encryption header check
        with conn.db_path.open("rb") as fh:
            header = fh.read(16)
        is_plaintext_sqlite = header == b"SQLite format 3\x00"
        if cfg.require_encryption_at_rest and is_plaintext_sqlite:
            records.append(
                {
                    "rule_id": "db-encryption-sqlite-unencrypted-at-rest",
                    "title": f"SQLite Database File Unencrypted at Rest ({target_label})",
                    "description": "SQLite file begins with plaintext 'SQLite format 3' header rather than encrypted SQLCipher storage.",
                    "category": "db_encryption",
                    "severity": "HIGH" if has_sensitive_data else "MEDIUM",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": "header=SQLite format 3 (unencrypted)",
                    "cwe_ids": ["CWE-311"],
                    "owasp_refs": ["A02:2021-Cryptographic Failures"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
        elif not is_plaintext_sqlite:
            records.append(
                {
                    "rule_id": "pass-db-encryption-at-rest",
                    "title": f"Database Storage Not Plaintext SQLite Header ({target_label})",
                    "description": "Database file does not expose a plaintext SQLite format 3 header.",
                    "category": "db_encryption",
                    "severity": "INFO",
                    "confidence": "HIGH",
                    "file_path": target_label,
                    "snippet": "encrypted-header",
                    "evidence_state": EvidenceState.PASS,
                }
            )

        # 4. File permission check (POSIX world-accessible check; on Windows checks read-only/mode cleanly)
        mode = stat.S_IMODE(os.stat(conn.db_path).st_mode)
        if os.name != "nt" and (mode & (stat.S_IROTH | stat.S_IWOTH)):
            records.append(
                {
                    "rule_id": "db-permission-world-accessible-file",
                    "title": f"Database File World-Accessible ({oct(mode)}) ({target_label})",
                    "description": f"Database file permissions {oct(mode)} grant read/write access to other system users.",
                    "category": "db_permission",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"mode={oct(mode)}",
                    "cwe_ids": ["CWE-732"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "pass-db-permission-readonly-connector",
                    "title": f"Read-Only Database Connector Enforced ({target_label})",
                    "description": "Database inspected strictly via read-only connector (mode=ro, PRAGMA query_only=ON).",
                    "category": "db_permission",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"readonly=True mode={oct(mode)}",
                    "evidence_state": EvidenceState.PASS,
                }
            )

        return records

    @staticmethod
    def _run_postgres_checks(cfg: DbTargetConfig, conn: PostgresReadOnlyConnector) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        target_label = cfg.target_name

        ssl_rows = conn.query_readonly("SHOW ssl")
        ssl_val = str(list(ssl_rows[0].values())[0]).lower() if ssl_rows else "off"
        if ssl_val != "on":
            records.append(
                {
                    "rule_id": "db-encryption-postgres-ssl-disabled",
                    "title": f"PostgreSQL TLS/SSL Transport Disabled ({target_label})",
                    "description": "PostgreSQL setting 'ssl' is not 'on'.",
                    "category": "db_encryption",
                    "severity": "CRITICAL",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"SHOW ssl -> {ssl_val}",
                    "cwe_ids": ["CWE-319"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "pass-db-encryption-postgres-ssl",
                    "title": f"PostgreSQL TLS/SSL Enabled ({target_label})",
                    "description": "PostgreSQL setting 'ssl' is 'on'.",
                    "category": "db_encryption",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": "SHOW ssl -> on",
                    "evidence_state": EvidenceState.PASS,
                }
            )

        pw_rows = conn.query_readonly("SHOW password_encryption")
        pw_val = str(list(pw_rows[0].values())[0]).lower() if pw_rows else "unknown"
        if pw_val in ("md5", "off", "plain"):
            records.append(
                {
                    "rule_id": "db-config-postgres-weak-password-encryption",
                    "title": f"PostgreSQL Weak Password Encryption ({pw_val}) ({target_label})",
                    "description": f"PostgreSQL uses '{pw_val}' instead of 'scram-sha-256'.",
                    "category": "db_config",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "file_path": target_label,
                    "snippet": f"password_encryption={pw_val}",
                    "cwe_ids": ["CWE-327"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        grant_rows = conn.query_readonly(
            "SELECT grantee, table_schema, table_name, privilege_type "
            "FROM information_schema.role_table_grants "
            "WHERE grantee = 'PUBLIC' AND table_schema NOT IN ('pg_catalog', 'information_schema')"
        )
        for g in grant_rows:
            records.append(
                {
                    "rule_id": "db-permission-postgres-public-grant",
                    "title": f"Overbroad PUBLIC Grant on {g.get('table_schema')}.{g.get('table_name')}",
                    "description": f"PUBLIC role holds {g.get('privilege_type')} privilege on {g.get('table_name')}.",
                    "category": "db_permission",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "file_path": f"{target_label}:{g.get('table_name')}",
                    "snippet": f"PUBLIC -> {g.get('privilege_type')}",
                    "cwe_ids": ["CWE-732"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        rls_rows = conn.query_readonly(
            "SELECT schemaname, tablename, rowsecurity FROM pg_tables WHERE schemaname = 'public'"
        )
        for r in rls_rows:
            if not bool(r.get("rowsecurity")):
                records.append(
                    {
                        "rule_id": "db-permission-postgres-rls-disabled",
                        "title": f"Row-Level Security Disabled on '{r.get('tablename')}' ({target_label})",
                        "description": f"Table '{r.get('tablename')}' in schema 'public' does not have rowsecurity enabled.",
                        "category": "db_permission",
                        "severity": "MEDIUM",
                        "confidence": "HIGH",
                        "file_path": f"{target_label}:{r.get('tablename')}",
                        "snippet": f"rowsecurity={r.get('rowsecurity')}",
                        "cwe_ids": ["CWE-639"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )

        return records

    def execute_canonical(
        self,
        db: Session,
        *,
        manager: AuthorizedDbConnectorManager,
        principal: AuthenticatedPrincipal | None,
        connector_id: str,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        permission: Permission = Permission.ASSESSMENT_EXECUTE,
        not_found_on_deny: bool = True,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        connection_factory: Callable[[], Any] | None = None,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Authorize caller, verify EngineRegistry & short-lived credential, and run read-only DB checks."""
        exec_ref = f"e16-db-{uuid4().hex[:12]}"

        try:
            cfg = manager.authorize_connector_access(
                db,
                principal=principal,
                connector_id=connector_id,
                organization_id=organization_id,
                project_id=project_id,
                permission=permission,
                not_found_on_deny=not_found_on_deny,
            )
        except ConnectorAccessError as exc:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"DB assurance authorization denied ({exc.reason_code}): {exc}",
                execution_ref=exec_ref,
            )

        if not cfg.target_verified or not cfg.consent_recorded:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Refused E16 DB assurance: target ownership or consent not verified.",
                execution_ref=exec_ref,
            )

        if not allow_fixture_mode:
            ok_reg, _, reg_msg = self.check_capability(registry, require_active=True)
            if not ok_reg:
                return self.not_verified_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason=reg_msg,
                    execution_ref=exec_ref,
                )

        connector: BaseReadOnlyDbConnector | None = None
        dsn_password = urlparse(cfg.dsn).password if cfg.dsn else None

        def _scrub_db_error(raw_msg: str) -> str:
            cleaned = raw_msg
            if dsn_password:
                cleaned = cleaned.replace(dsn_password, "[REDACTED:url-credential]")
            return redact_evidence_text(cleaned)

        try:
            cfg, connector, _ = manager.open_readonly_connector(
                db,
                principal=principal,
                connector_id=connector_id,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                permission=permission,
                not_found_on_deny=not_found_on_deny,
                connection_factory=connection_factory,
            )
            if isinstance(connector, SqliteReadOnlyConnector):
                records = self._run_sqlite_checks(cfg, connector)
            elif isinstance(connector, PostgresReadOnlyConnector):
                records = self._run_postgres_checks(cfg, connector)
            else:
                raise ValueError(f"Unsupported connector type: {type(connector).__name__}")
            records.extend(self._evaluate_backup_policy(cfg))
        except TimeoutError as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                exit_code=124,
                status="TIMEOUT",
                reason=_scrub_db_error(f"Database assurance check timed out: {exc}"),
                execution_ref=exec_ref,
            )
        except Exception as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=_scrub_db_error(f"Database assurance check failed: {exc}"),
                execution_ref=exec_ref,
            )
        finally:
            if connector is not None:
                connector.close()
            manager.revoke_scan_credentials(scan_id)

        exec_res = ApiDbExecutionResult(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            status="COMPLETED",
            exit_code=0,
            execution_ref=exec_ref,
            records=records,
            metadata={"dialect": cfg.dialect, "target_name": cfg.target_name, "readonly_enforced": True},
        )
        return self.normalize_canonical(
            exec_res,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
        )
