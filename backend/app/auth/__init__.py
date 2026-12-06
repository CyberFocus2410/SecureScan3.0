"""OpenID Connect authentication package (Phase 02.2)."""
from app.auth.oidc_config import OidcConfigError, OidcProviderConfig, load_trusted_oidc_config
from app.auth.oidc_verifier import (
    JwksCache,
    OidcTokenVerificationError,
    VerifiedIdTokenClaims,
    verify_id_token,
)
from app.auth.oidc_service import (
    OidcAuthenticationError,
    OidcCallbackResult,
    OidcLoginInitiation,
    complete_oidc_callback,
    initiate_oidc_login,
)
from app.auth.session_service import (
    IssuedSessionResult,
    SessionSecurityError,
    ValidatedSession,
    issue_authenticated_session,
    renew_and_rotate_session,
    revoke_all_user_sessions,
    revoke_session,
    validate_authenticated_session,
)

__all__ = [
    "OidcConfigError",
    "OidcProviderConfig",
    "load_trusted_oidc_config",
    "JwksCache",
    "OidcTokenVerificationError",
    "VerifiedIdTokenClaims",
    "verify_id_token",
    "OidcAuthenticationError",
    "OidcCallbackResult",
    "OidcLoginInitiation",
    "initiate_oidc_login",
    "complete_oidc_callback",
    "IssuedSessionResult",
    "SessionSecurityError",
    "ValidatedSession",
    "issue_authenticated_session",
    "validate_authenticated_session",
    "renew_and_rotate_session",
    "revoke_session",
    "revoke_all_user_sessions",
]
