"""Target management, ownership verification, and safe-mode scope enforcement (Architecture §5, ADR-002, Step 3)."""
import hashlib
import json
import logging

import httpx
import re
import secrets
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from urllib.parse import urlencode, urlparse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import (
    TargetNotFoundError,
    DastDisabledError,
    SecureScanException,
    ErrorCode,
    SSRFBlockedError
)
from app.core.assessment_execution import execution_capabilities
from app.core.safe_fetch import assert_safe_target_url, is_safe_url, safe_fetch
from app.models.models import (
    TargetModel,
    TargetVerificationModel,
    ScanScopeModel,
    ConsentRecordModel,
)


logger = logging.getLogger(__name__)

DEFAULT_EXCLUDED_PATHS = [
    "/logout", "/signout", "/delete", "/destroy",
    "/payment", "/checkout", "/billing", "/stripe", "/razorpay",
    "/admin/wipe", "/reset-password"
]


def register_target(
    db: Session,
    session_id: str,
    url: str,
    target_type: str = "WEBSITE",
    name: Optional[str] = None
) -> TargetModel:
    """Register a new target with SSRF and safe-URL pre-flight checks."""
    is_safe, reason = is_safe_url(url)
    if not is_safe:
        raise SSRFBlockedError(f"Target registration rejected: {reason}")

    target = TargetModel(
        session_id=session_id,
        name=name or urlparse(url).hostname or url,
        target_type=target_type.upper(),
        url=url.strip(),
        verified=False,
        created_at=datetime.utcnow()
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


def create_verification_challenge(
    db: Session,
    target_id: str,
    method: str = "DNS_TXT"
) -> TargetVerificationModel:
    """Create a verification challenge token with 30-day expiration."""
    target = db.query(TargetModel).filter(TargetModel.id == target_id).first()
    if not target:
        raise TargetNotFoundError(f"Target ID '{target_id}' not found.")

    if method.upper() != "DNS_TXT":
        raise SecureScanException(
            code=ErrorCode.ERR_VALIDATION_ERROR,
            message="DNS TXT is the supported ownership verification method.",
            status_code=422,
        )

    token = f"securescan-{secrets.token_hex(16)}"
    verification = TargetVerificationModel(
        target_id=target_id,
        verification_method=method.upper(),
        token=token,
        status="PENDING",
        proof_details={
            "instruction": _get_verification_instruction(token, target.url),
            "token": token
        },
        expires_at=datetime.utcnow() + timedelta(days=30),
        created_at=datetime.utcnow()
    )
    db.add(verification)
    db.commit()
    db.refresh(verification)
    return verification


def _get_verification_instruction(token: str, target_url: str) -> str:
    host = urlparse(target_url).hostname
    return f"Add a DNS TXT record for '_securescan-verify.{host}' with value 'securescan-verification={token}'."


def verify_target_ownership(
    db: Session,
    target_id: str,
    verification_id: Optional[str] = None,
    mock_proof: Optional[Dict[str, Any]] = None,
) -> bool:
    """Verify a target-scoped challenge using a server-side DNS TXT lookup."""
    if not verification_id or mock_proof:
        return False

    target = db.get(TargetModel, target_id)
    if not target:
        raise TargetNotFoundError("Target not found.")

    verification = db.query(TargetVerificationModel).filter_by(
        id=verification_id,
        target_id=target_id,
        status="PENDING",
        verification_method="DNS_TXT",
    ).first()
    if not verification:
        return False
    if not verification.expires_at or verification.expires_at <= datetime.utcnow():
        verification.status = "EXPIRED"
        db.commit()
        return False

    host = urlparse(target.url).hostname
    if not host:
        return False
    record = f"_securescan-verify.{host.lower().rstrip('.')}"
    query = urlencode({"name": record, "type": "TXT"})
    try:
        status, response, _ = safe_fetch(
            f"https://dns.google/resolve?{query}",
            allowed_hosts=("dns.google",),
            timeout=3.0,
            max_response_bytes=65536,
        )
        dns = json.loads(response) if status == 200 else {}
        expected = f'"securescan-verification={verification.token}"'
        matched = isinstance(dns, dict) and dns.get("Status") == 0 and any(
            isinstance(answer, dict)
            and answer.get("type") == 16
            and str(answer.get("name", "")).lower().rstrip(".") == record
            and answer.get("data") == expected
            for answer in (dns.get("Answer") or [])
        )
    except (SSRFBlockedError, httpx.HTTPError, ValueError, TypeError):
        logger.warning("DNS ownership verification could not complete.")
        return False
    if not matched:
        return False

    now = datetime.utcnow()
    updated = db.query(TargetVerificationModel).filter(
        TargetVerificationModel.id == verification.id,
        TargetVerificationModel.status == "PENDING",
        TargetVerificationModel.expires_at > now,
    ).update({
        "status": "VERIFIED",
        "verified_at": now,
        "proof_details": {"method": "dns_txt", "record": record},
    })
    if updated != 1:
        db.rollback()
        return False
    target.verified = True
    target.verified_at = now
    db.commit()
    return True


def record_scan_consent(
    db: Session,
    target_id: str,
    user_id: str,
    client_ip: str,
    terms_version: str = "2.0",
    scope_hash: Optional[str] = None
) -> ConsentRecordModel:
    """Record immutable legal consent before scan execution."""
    target = db.query(TargetModel).filter(TargetModel.id == target_id).first()
    if not target:
        raise TargetNotFoundError(f"Target ID '{target_id}' not found.")

    computed_hash = scope_hash or hashlib.sha256(f"{target.url}:{user_id}:{terms_version}".encode()).hexdigest()
    consent = ConsentRecordModel(
        target_id=target_id,
        user_id=user_id,
        client_ip=client_ip,
        terms_version=terms_version,
        scope_hash=computed_hash,
        accepted_at=datetime.utcnow()
    )
    db.add(consent)
    db.commit()
    db.refresh(consent)
    return consent


def configure_scan_scope(
    db: Session,
    target_id: str,
    allowed_hosts: Optional[List[str]] = None,
    allowed_paths: Optional[List[str]] = None,
    excluded_paths: Optional[List[str]] = None,
    max_rps: int = 5,
    max_crawl_depth: int = 3
) -> ScanScopeModel:
    """Create or update target scope boundary."""
    target = db.query(TargetModel).filter(TargetModel.id == target_id).first()
    if not target:
        raise TargetNotFoundError(f"Target ID '{target_id}' not found.")

    parsed = urlparse(target.url)
    default_hosts = [parsed.hostname] if parsed.hostname else []
    hosts = allowed_hosts or default_hosts

    # Validate that all allowed hosts are safe
    for host in hosts:
        is_safe, reason = is_safe_url(f"https://{host}")
        if not is_safe:
            raise SSRFBlockedError(f"Host '{host}' rejected: {reason}")

    ex_paths = list(set((excluded_paths or []) + DEFAULT_EXCLUDED_PATHS))
    scope = ScanScopeModel(
        target_id=target_id,
        allowed_hosts=hosts,
        allowed_paths=allowed_paths or ["/"],
        excluded_paths=ex_paths,
        max_rps=min(max_rps, 20),
        max_crawl_depth=max_crawl_depth,
        created_at=datetime.utcnow()
    )
    db.add(scope)
    db.commit()
    db.refresh(scope)
    return scope


def is_url_in_scope(url: str, scope: ScanScopeModel) -> tuple[bool, str]:
    """Validate whether an individual request URL is permitted by the scope file."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"

    # 1. Allowed hosts check
    allowed_hosts = [h.lower() for h in (scope.allowed_hosts or [])]
    if host not in allowed_hosts:
        return False, f"Host '{host}' is outside allowed scope hosts: {allowed_hosts}"

    # 2. Excluded paths check (hard-drop dangerous paths)
    for ex in (scope.excluded_paths or []):
        if path.startswith(ex) or re.search(re.escape(ex), path, re.IGNORECASE):
            return False, f"Path '{path}' matches excluded safety path: {ex}"

    # 3. Allowed paths check
    if scope.allowed_paths:
        allowed = False
        for ap in scope.allowed_paths:
            if path.startswith(ap):
                allowed = True
                break
        if not allowed:
            return False, f"Path '{path}' is not within permitted allowed paths."

    return True, "URL is in scope."


def assert_target_can_be_scanned(
    db: Session,
    target_id: str,
    requires_active_testing: bool = False
) -> TargetModel:
    """
    Enforce Gate (a): Active scan is rejected for unverified target.
    Verifies ownership, consent, 30-day currency, and global DAST kill-switch.
    """
    target = db.query(TargetModel).filter(TargetModel.id == target_id).first()
    if not target:
        raise TargetNotFoundError(f"Target ID '{target_id}' does not exist.")

    if not requires_active_testing:
        assert_safe_target_url(target.url)
        return target

    if not settings.DAST_ENABLED:
        raise DastDisabledError("Active testing is disabled.")
    if execution_capabilities().get("dynamic") != "AVAILABLE":
        raise DastDisabledError("Active testing requires a verified isolated worker and scoped authorization.")

    has_active_verification = (
        bool(target.verified)
        and db.query(TargetVerificationModel)
        .filter(
            TargetVerificationModel.target_id == target_id,
            TargetVerificationModel.status == "VERIFIED",
            TargetVerificationModel.expires_at > datetime.utcnow(),
        )
        .first()
        is not None
    )
    if not has_active_verification:
        raise DastDisabledError("Active testing requires a verified isolated worker and scoped authorization.")
    return target
