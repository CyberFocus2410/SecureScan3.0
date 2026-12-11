"""Application configuration using Pydantic Settings."""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Union, List
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Global application settings and environment overrides."""
    PROJECT_NAME: str = "SecureScan AI"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str = "sqlite:///./securescan_dev.db"

    # Redis & RQ
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_PASSWORD: str | None = None
    RQ_QUEUE_NAME: str = "securescan_audits"

    # Governance & Dates
    AS_OF_DATE: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        description="Statutory baseline as-of date (UTC). Defaults to today's date."
    )

    # Sandbox Isolation (Architecture §5, ADR-002)
    EXECUTION_ENABLED: bool = False
    DAST_ENABLED: bool = False
    RUNTIME_DB_ENABLED: bool = False
    SANDBOX_BACKEND: str = "auto"
    SANDBOX_IMAGE: str = "securescan-012b-static:local"
    SANDBOX_ALLOW_HOSTED_SUBPROCESS: bool = False
    SCANNER_NETWORK_POLICY_MODE: str = "deny"  # "deny" | "egress_proxy"
    SCANNER_EGRESS_PROXY_URL: str | None = None
    SCANNER_EGRESS_DOCKER_NETWORK: str = "securescan-egress"
    THREAT_INTEL_EGRESS_ENABLED: bool = False
    SECURESCAN_PROCESS_ROLE: str = "all"  # "api" | "worker" | "all"
    WORKER_HEARTBEAT_TTL_SECONDS: int = 45

    # AI Swarm LLM & Remediation Integrations (opt-in)
    SWARM_LLM_PROVIDER: str = "mock"
    SWARM_LLM_BASE_URL: str | None = None
    SWARM_LLM_MODEL: str = "llama3.1"
    SWARM_LLM_API_KEY: str | None = None
    LIVE_GITHUB_WRITES_ENABLED: bool = False
    GITHUB_TOKEN: str | None = None

    # Security & CORS
    CORS_ORIGINS: list[str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://securescanbox.xyz",
        "https://www.securescanbox.xyz",
        "https://secure-scan-two.vercel.app",
    ]
    CORS_ORIGIN_REGEX: str | None = None

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str):
            v_stripped = v.strip()
            if v_stripped.startswith("[") and v_stripped.endswith("]"):
                try:
                    return json.loads(v_stripped)
                except json.JSONDecodeError as exc:
                    import logging
                    logging.getLogger(__name__).debug("Falling back to CSV CORS_ORIGINS parsing: %s", exc)
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, list):
            return v
        return [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "https://securescanbox.xyz",
            "https://www.securescanbox.xyz",
            "https://secure-scan-two.vercel.app",
        ]
    SECURITY_HEADERS_ENABLED: bool = True
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 120
    WEBHOOK_SECRET: str | None = None
    WEBHOOK_ALLOWED_HOSTS: list[str] = []
    ADMIN_TOOLS_TOKEN: str | None = None

    # OpenID Connect (OIDC) & Multi-Provider Authentication (Phases 02.2, 02.6+)
    OIDC_ENABLED: bool = False
    OIDC_PROVIDER_NAME: str = "oidc"
    OIDC_ISSUER: str | None = None
    OIDC_CLIENT_ID: str | None = None
    OIDC_CLIENT_SECRET: str | None = None
    OIDC_REDIRECT_URI: str | None = None
    OIDC_ALLOWED_ALGORITHMS: list[str] = ["RS256", "ES256", "PS256"]
    OIDC_ALLOW_INSECURE_HTTP_LOCALHOST: bool = False
    OIDC_HTTP_TIMEOUT_SECONDS: float = 5.0
    OIDC_MAX_RESPONSE_BYTES: int = 262144
    OIDC_CLOCK_SKEW_SECONDS: int = 60
    OIDC_JWKS_CACHE_TTL_SECONDS: int = 300
    OIDC_UNKNOWN_KID_MIN_REFRESH_INTERVAL_SECONDS: int = 30
    OIDC_AUTH_TRANSACTION_TTL_SECONDS: int = 300
    OIDC_AUTO_PROVISION_USERS: bool = False
    OIDC_ALLOWED_RETURN_HOSTS: list[str] = []

    # Multi-Provider Authentication (Google, GitHub, Enterprise OIDC, Keycloak)
    PUBLIC_APP_URL: str = "http://127.0.0.1:4173"
    TRUSTED_FRONTEND_ORIGINS: list[str] = []
    AUTH_CALLBACK_BASE_URL: str = "http://127.0.0.1:4173"
    SESSION_COOKIE_SAMESITE: str = "lax"

    GOOGLE_AUTH_ENABLED: bool = False
    GOOGLE_CLIENT_ID: str | None = None
    GOOGLE_CLIENT_SECRET: str | None = None
    GOOGLE_AUTO_PROVISION_USERS: bool = True

    GITHUB_AUTH_ENABLED: bool = False
    GITHUB_CLIENT_ID: str | None = None
    GITHUB_CLIENT_SECRET: str | None = None
    GITHUB_AUTO_PROVISION_USERS: bool = True

    ENTERPRISE_OIDC_ENABLED: bool = False
    ENTERPRISE_OIDC_ISSUER: str | None = None
    ENTERPRISE_OIDC_CLIENT_ID: str | None = None
    ENTERPRISE_OIDC_CLIENT_SECRET: str | None = None
    ENTERPRISE_OIDC_AUTO_PROVISION_USERS: bool = False

    KEYCLOAK_AUTH_ENABLED: bool = False
    KEYCLOAK_ISSUER: str | None = None
    KEYCLOAK_CLIENT_ID: str | None = None
    KEYCLOAK_CLIENT_SECRET: str | None = None
    KEYCLOAK_AUTO_PROVISION_USERS: bool = True
    KEYCLOAK_VISIBLE: bool = True

    # Authenticated Session Lifecycle & CSRF (Phase 02.3)
    SESSION_IDLE_TTL_SECONDS: int = 1800
    SESSION_ABSOLUTE_TTL_SECONDS: int = 28800
    SESSION_CSRF_HEADER_NAME: str = "X-CSRF-Token"
    SESSION_TRUSTED_ORIGINS: list[str] = []

    # Paths
    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent.parent
    POLICY_DIR: Path = Path(__file__).resolve().parent.parent.parent.parent / "policies"
    WORKTREE_STORAGE_DIR: Path = Path(__file__).resolve().parent.parent.parent.parent / "tmp" / "worktrees"
    EVIDENCE_STORAGE_DIR: Path = Path(__file__).resolve().parent.parent.parent.parent / "tmp" / "evidence"
    REPORTS_STORAGE_DIR: Path = Path(__file__).resolve().parent.parent.parent.parent / "tmp" / "reports"

    # AI Configuration (Optional P1)
    GEMINI_API_KEY: str | None = None
    AI_EXPLAIN_ENABLED: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()


def is_production_environment(cfg: Settings | None = None) -> bool:
    """Return True when the configured runtime environment is production."""
    c = cfg or settings
    return (c.ENVIRONMENT or "").strip().lower() in ("production", "prod")


def validate_production_settings(cfg: Settings | None = None) -> list[str]:
    """Return a list of blocking configuration violations when running in production."""
    c = cfg or settings
    violations: list[str] = []
    if (c.ENVIRONMENT or "").strip().lower() not in ("production", "prod"):
        return violations
    if c.DEBUG:
        violations.append("DEBUG must be false in production.")
    if c.SANDBOX_ALLOW_HOSTED_SUBPROCESS:
        violations.append("SANDBOX_ALLOW_HOSTED_SUBPROCESS must be false in production; unisolated host subprocess execution is forbidden.")
    if (c.SANDBOX_BACKEND or "").strip().lower() in ("hosted-container", "subprocess-dev", "subprocess"):
        violations.append(f"SANDBOX_BACKEND='{c.SANDBOX_BACKEND}' is forbidden in production.")
    if c.OIDC_ALLOW_INSECURE_HTTP_LOCALHOST:
        violations.append("OIDC_ALLOW_INSECURE_HTTP_LOCALHOST must be false in production.")
    if c.EXECUTION_ENABLED and not (c.REDIS_URL or "").strip():
        violations.append("REDIS_URL is required when EXECUTION_ENABLED=true in production.")
    if (c.REDIS_URL or "").strip():
        from urllib.parse import urlparse

        parsed_redis = urlparse(c.REDIS_URL.strip())
        if parsed_redis.scheme not in ("redis", "rediss"):
            violations.append("REDIS_URL must use redis:// or rediss:// scheme in production.")
        elif not parsed_redis.password and not (getattr(c, "REDIS_PASSWORD", None) or "").strip():
            violations.append("REDIS_URL must configure authentication credentials in production.")
    net_mode = (getattr(c, "SCANNER_NETWORK_POLICY_MODE", "deny") or "deny").strip().lower()
    if net_mode not in ("deny", "egress_proxy"):
        violations.append(f"Unsupported SCANNER_NETWORK_POLICY_MODE='{net_mode}'.")
    elif net_mode == "egress_proxy":
        proxy_raw = (getattr(c, "SCANNER_EGRESS_PROXY_URL", None) or "").strip()
        if not proxy_raw:
            violations.append("SCANNER_EGRESS_PROXY_URL is required when SCANNER_NETWORK_POLICY_MODE='egress_proxy'.")
        else:
            from urllib.parse import urlparse
            parsed_proxy = urlparse(proxy_raw)
            p_host = (parsed_proxy.hostname or "").strip().lower()
            if parsed_proxy.scheme.lower() not in ("http", "https") or not p_host:
                violations.append("SCANNER_EGRESS_PROXY_URL must use http(s):// with a valid hostname.")
            elif p_host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or p_host.endswith(".localhost"):
                violations.append("SCANNER_EGRESS_PROXY_URL cannot use a loopback host in production.")
        egress_net = (getattr(c, "SCANNER_EGRESS_DOCKER_NETWORK", "") or "").strip().lower()
        if not egress_net or egress_net in ("bridge", "host", "none", "default", "docker0"):
            violations.append(
                f"SCANNER_EGRESS_DOCKER_NETWORK='{egress_net}' is forbidden in production; specify a dedicated '--internal' Docker network."
            )
    return violations

