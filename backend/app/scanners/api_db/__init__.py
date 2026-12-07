"""WO-09 API Contract/Fuzz, Read-Only Database Assurance, and External-Service Health engines (E09, E16, E21)."""
from __future__ import annotations

from app.scanners.api_db.base import (
    DEFAULT_API_DB_FAILURE_SEMANTICS,
    ApiDbEngineId,
    ApiDbExecutionResult,
    ApiDbFailureSemantics,
    BaseApiDbAdapter,
    verify_network_target_prerequisites,
)
from app.scanners.api_db.e09_api_contract import (
    ApiContractFuzzAdapter,
    ApiResponseSnapshot,
    NewmanAdapter,
    SchemathesisAdapter,
)
from app.scanners.api_db.e16_database_assurance import (
    ALLOWED_READONLY_FIRST_TOKENS,
    ALLOWED_READONLY_PRAGMAS,
    FORBIDDEN_SQL_FUNCTIONS,
    FORBIDDEN_SQL_KEYWORDS,
    AuthorizedDbConnectorManager,
    BaseReadOnlyDbConnector,
    ConnectorAccessError,
    DatabaseAssuranceAdapter,
    DbBackupPolicy,
    DbTargetConfig,
    PostgresReadOnlyConnector,
    ReadOnlySqlViolationError,
    SqliteReadOnlyConnector,
    validate_readonly_sql,
)
from app.scanners.api_db.e21_external_services import (
    MAX_REQUEST_TIMEOUT_SECONDS,
    MAX_SERVICES_PER_RUN,
    ExternalServiceHealthAdapter,
    ExternalServiceSpec,
    default_tls_probe,
)

API_DB_ADAPTER_CLASSES: dict[str, type[BaseApiDbAdapter]] = {
    "schemathesis": SchemathesisAdapter,
    "newman": NewmanAdapter,
    "db_assurance": DatabaseAssuranceAdapter,
    "external_services": ExternalServiceHealthAdapter,
}

__all__ = [
    "ALLOWED_READONLY_FIRST_TOKENS",
    "ALLOWED_READONLY_PRAGMAS",
    "API_DB_ADAPTER_CLASSES",
    "ApiContractFuzzAdapter",
    "ApiDbEngineId",
    "ApiDbExecutionResult",
    "ApiDbFailureSemantics",
    "ApiResponseSnapshot",
    "AuthorizedDbConnectorManager",
    "BaseApiDbAdapter",
    "BaseReadOnlyDbConnector",
    "ConnectorAccessError",
    "DEFAULT_API_DB_FAILURE_SEMANTICS",
    "DatabaseAssuranceAdapter",
    "DbBackupPolicy",
    "DbTargetConfig",
    "ExternalServiceHealthAdapter",
    "ExternalServiceSpec",
    "FORBIDDEN_SQL_FUNCTIONS",
    "FORBIDDEN_SQL_KEYWORDS",
    "MAX_REQUEST_TIMEOUT_SECONDS",
    "MAX_SERVICES_PER_RUN",
    "NewmanAdapter",
    "PostgresReadOnlyConnector",
    "ReadOnlySqlViolationError",
    "SchemathesisAdapter",
    "SqliteReadOnlyConnector",
    "default_tls_probe",
    "validate_readonly_sql",
    "verify_network_target_prerequisites",
]
