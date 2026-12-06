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
]
