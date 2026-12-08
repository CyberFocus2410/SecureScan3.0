"""Centralized opaque session lifecycle, rotation, and revocation service (Phase 02.3)."""
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import secrets
from typing import Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.authorization.interfaces import AuthenticatedPrincipal, SessionReference
from app.authorization.permissions import PrincipalType
from app.core.config import Settings, settings as default_settings
from app.models.platform import (
    AuthenticatedSessionModel,
    SessionAuditEventModel,
    UserModel,
)


class SessionSecurityError(ValueError):
    """Raised when session issuance, validation, rotation, or revocation fails."""

    def __init__(self, message: str, *, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class IssuedSessionResult:
    """Result of issuing or rotating an opaque session (raw secrets kept out of DB)."""

    session: AuthenticatedSessionModel
    raw_credential: str
    csrf_token: str


@dataclass(frozen=True)
class ValidatedSession:
    """Validated session, active user, and derived AuthenticatedPrincipal."""

    session: AuthenticatedSessionModel
    user: UserModel
    principal: AuthenticatedPrincipal


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _record_event(
    db: Session,
    *,
    session_id: str,
    user_id: str,
    event_type: str,
    reason: Optional[str] = None,
    created_at: Optional[datetime] = None,
) -> None:
    db.add(
        SessionAuditEventModel(
            session_id=session_id,
            user_id=user_id,
            event_type=event_type,
            reason=reason,
            created_at=created_at or datetime.utcnow(),
        )
    )


def issue_authenticated_session(
    db: Session,
    *,
    user: UserModel,
    issuer: str,
    subject: str,
    provider_name: str,
    cfg: Settings = default_settings,
    now: Optional[datetime] = None,
) -> IssuedSessionResult:
    """Issue a new >=256-bit opaque server-side session for an active verified user."""
    if user.status != "ACTIVE":
        raise SessionSecurityError(
            f"Cannot issue session for non-active user (status={user.status}).",
            status_code=403,
        )

    current_time = now or datetime.utcnow()
    idle_ttl = max(60, int(cfg.SESSION_IDLE_TTL_SECONDS))
    abs_ttl = max(idle_ttl, int(cfg.SESSION_ABSOLUTE_TTL_SECONDS))
    raw_credential = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    session = AuthenticatedSessionModel(
        user_id=user.id,
        credential_hash=sha256_hex(raw_credential),
        csrf_token_hash=sha256_hex(csrf_token),
        status="ACTIVE",
        auth_provider=provider_name,
        issuer=issuer,
        subject=subject,
        rotation_count=0,
        created_at=current_time,
        last_activity_at=current_time,
        idle_expires_at=current_time + timedelta(seconds=idle_ttl),
        absolute_expires_at=current_time + timedelta(seconds=abs_ttl),
    )
    try:
        db.add(session)
        db.flush()
        _record_event(
            db,
            session_id=session.id,
            user_id=user.id,
            event_type="ISSUED",
            reason="oidc_login",
            created_at=current_time,
        )
        db.commit()
        db.refresh(session)
    except SQLAlchemyError as exc:
        db.rollback()
        raise SessionSecurityError("Failed to persist authenticated session.", status_code=500) from exc

    return IssuedSessionResult(
        session=session,
        raw_credential=raw_credential,
        csrf_token=csrf_token,
    )


def validate_authenticated_session(
    db: Session,
    *,
    raw_credential: Optional[str],
    cfg: Settings = default_settings,
    touch_activity: bool = True,
    now: Optional[datetime] = None,
) -> ValidatedSession:
    """Authoritative centralized session validity check (fail closed on any error)."""
    if not raw_credential or not isinstance(raw_credential, str):
        raise SessionSecurityError("Authentication required.", status_code=401)
    cleaned = raw_credential.strip()
    if len(cleaned) < 32 or len(cleaned) > 256:
        raise SessionSecurityError("Malformed session credential.", status_code=401)

    current_time = now or datetime.utcnow()
    cred_hash = sha256_hex(cleaned)

    try:
        session = (
            db.query(AuthenticatedSessionModel)
            .filter(AuthenticatedSessionModel.credential_hash == cred_hash)
            .first()
        )
        if session is None:
            raise SessionSecurityError("Invalid or unknown session.", status_code=401)

        if session.status != "ACTIVE":
            raise SessionSecurityError(f"Session is not active (status={session.status}).", status_code=401)

        if current_time >= session.idle_expires_at or current_time >= session.absolute_expires_at:
            expired = (
                db.query(AuthenticatedSessionModel)
                .filter(
                    AuthenticatedSessionModel.id == session.id,
                    AuthenticatedSessionModel.status == "ACTIVE",
                )
                .update({"status": "EXPIRED"}, synchronize_session=False)
            )
            if expired == 1:
                reason = (
                    "absolute_expiration"
                    if current_time >= session.absolute_expires_at
                    else "idle_expiration"
                )
                _record_event(
                    db,
                    session_id=session.id,
                    user_id=session.user_id,
                    event_type="EXPIRED",
                    reason=reason,
                    created_at=current_time,
                )
                db.commit()
            raise SessionSecurityError("Session has expired.", status_code=401)

        user = db.get(UserModel, session.user_id)
        if user is None or user.status != "ACTIVE":
            raise SessionSecurityError("User account is not active.", status_code=403)

        if touch_activity:
            idle_ttl = max(60, int(cfg.SESSION_IDLE_TTL_SECONDS))
            new_idle = min(current_time + timedelta(seconds=idle_ttl), session.absolute_expires_at)
            db.query(AuthenticatedSessionModel).filter(
                AuthenticatedSessionModel.id == session.id,
                AuthenticatedSessionModel.status == "ACTIVE",
            ).update(
                {"last_activity_at": current_time, "idle_expires_at": new_idle},
                synchronize_session=False,
            )
            db.commit()
            db.refresh(session)
    except SessionSecurityError:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise SessionSecurityError("Session validation unavailable.", status_code=401) from exc

    effective_expiry = min(session.idle_expires_at, session.absolute_expires_at)
    principal = AuthenticatedPrincipal(
        user_id=user.id,
        principal_type=PrincipalType.HUMAN_USER,
        issuer=session.issuer,
        subject=session.subject,
        session=SessionReference(
            session_id=session.id,
            issued_at=session.created_at,
            expires_at=effective_expiry,
            revoked=False,
        ),
        is_active=True,
    )
    return ValidatedSession(session=session, user=user, principal=principal)


def renew_and_rotate_session(
    db: Session,
    *,
    raw_credential: Optional[str],
    cfg: Settings = default_settings,
    now: Optional[datetime] = None,
) -> IssuedSessionResult:
    """Atomically rotate session credential & CSRF token without extending absolute lifetime."""
    current_time = now or datetime.utcnow()
    validated = validate_authenticated_session(
        db,
        raw_credential=raw_credential,
        cfg=cfg,
        touch_activity=False,
        now=current_time,
    )
    old_hash = sha256_hex(raw_credential.strip())
    new_credential = secrets.token_urlsafe(32)
    new_csrf = secrets.token_urlsafe(32)
    idle_ttl = max(60, int(cfg.SESSION_IDLE_TTL_SECONDS))
    new_idle = min(current_time + timedelta(seconds=idle_ttl), validated.session.absolute_expires_at)

    try:
        updated = (
            db.query(AuthenticatedSessionModel)
            .filter(
                AuthenticatedSessionModel.id == validated.session.id,
                AuthenticatedSessionModel.credential_hash == old_hash,
                AuthenticatedSessionModel.status == "ACTIVE",
                AuthenticatedSessionModel.idle_expires_at > current_time,
                AuthenticatedSessionModel.absolute_expires_at > current_time,
            )
            .update(
                {
                    "credential_hash": sha256_hex(new_credential),
                    "csrf_token_hash": sha256_hex(new_csrf),
                    "rotation_count": AuthenticatedSessionModel.rotation_count + 1,
                    "last_rotated_at": current_time,
                    "last_activity_at": current_time,
                    "idle_expires_at": new_idle,
                },
                synchronize_session=False,
            )
        )
        if updated != 1:
            db.rollback()
            raise SessionSecurityError(
                "Session renewal conflicted or session is no longer active.",
                status_code=401,
            )

        _record_event(
            db,
            session_id=validated.session.id,
            user_id=validated.user.id,
            event_type="RENEWED",
            reason="credential_rotated",
            created_at=current_time,
        )
        db.commit()
        db.refresh(validated.session)
    except SessionSecurityError:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise SessionSecurityError("Session renewal failed.", status_code=401) from exc

    return IssuedSessionResult(
        session=validated.session,
        raw_credential=new_credential,
        csrf_token=new_csrf,
    )


def rotate_csrf_token(db: Session, *, session: AuthenticatedSessionModel) -> str:
    """Issue a fresh in-memory CSRF token for an already-validated active session."""
    new_csrf = secrets.token_urlsafe(32)
    updated = (
        db.query(AuthenticatedSessionModel)
        .filter(
            AuthenticatedSessionModel.id == session.id,
            AuthenticatedSessionModel.status == "ACTIVE",
        )
        .update({"csrf_token_hash": sha256_hex(new_csrf)}, synchronize_session=False)
    )
    if updated != 1:
        db.rollback()
        raise SessionSecurityError("Session is no longer active.", status_code=401)
    db.commit()
    return new_csrf


def revoke_session(
    db: Session,
    *,
    session_id: str,
    actor_user_id: str,
    reason: str = "revoked",
    event_type: str = "REVOKED",
    now: Optional[datetime] = None,
) -> bool:
    """Revoke a specific session belonging to actor_user_id."""
    current_time = now or datetime.utcnow()
    try:
        target = db.get(AuthenticatedSessionModel, session_id)
        if target is None or target.user_id != actor_user_id:
            raise SessionSecurityError("Session not found.", status_code=404)

        updated = (
            db.query(AuthenticatedSessionModel)
            .filter(
                AuthenticatedSessionModel.id == session_id,
                AuthenticatedSessionModel.user_id == actor_user_id,
                AuthenticatedSessionModel.status == "ACTIVE",
            )
            .update(
                {
                    "status": "REVOKED",
                    "revoked_at": current_time,
                    "revocation_reason": reason,
                },
                synchronize_session=False,
            )
        )
        if updated == 1:
            _record_event(
                db,
                session_id=session_id,
                user_id=actor_user_id,
                event_type=event_type,
                reason=reason,
                created_at=current_time,
            )
        db.commit()
        return updated == 1
    except SessionSecurityError:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise SessionSecurityError("Session revocation failed.", status_code=500) from exc


def revoke_all_user_sessions(
    db: Session,
    *,
    user_id: str,
    reason: str = "user_revoked_all",
    now: Optional[datetime] = None,
) -> int:
    """Revoke all active sessions belonging to user_id."""
    current_time = now or datetime.utcnow()
    try:
        active_ids = [
            row[0]
            for row in db.query(AuthenticatedSessionModel.id)
            .filter(
                AuthenticatedSessionModel.user_id == user_id,
                AuthenticatedSessionModel.status == "ACTIVE",
            )
            .all()
        ]
        if not active_ids:
            return 0
        updated = (
            db.query(AuthenticatedSessionModel)
            .filter(
                AuthenticatedSessionModel.user_id == user_id,
                AuthenticatedSessionModel.status == "ACTIVE",
            )
            .update(
                {
                    "status": "REVOKED",
                    "revoked_at": current_time,
                    "revocation_reason": reason,
                },
                synchronize_session=False,
            )
        )
        for sid in active_ids:
            _record_event(
                db,
                session_id=sid,
                user_id=user_id,
                event_type="REVOKED",
                reason=reason,
                created_at=current_time,
            )
        db.commit()
        return int(updated)
    except SQLAlchemyError as exc:
        db.rollback()
        raise SessionSecurityError("User-wide session revocation failed.", status_code=500) from exc
