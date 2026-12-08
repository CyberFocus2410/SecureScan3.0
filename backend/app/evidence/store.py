"""Tamper-evident, encrypted, tenant-isolated Evidence Store (WO-04).

Provides:
- ObjectStorageBackend interface + S3/MinIO backend + safe local FS backend
- Encryption at rest using AES-256-GCM (default) or Fernet
- Mandatory secret redaction at ingest ([REDACTED:<type>]) prior to encryption/storage/logging
- SHA-256 digests (plaintext and ciphertext) and retention metadata governance
- Hash-chained append-only tamper-evident log with full blob + chain verify_chain()
- Default-deny tenant isolation on all reads, exports, and purges
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import Permission
from app.core.domain_enums import EvidenceTier
from app.evidence.schemas import (
    EvidenceReference,
    RetentionMetadata,
    redact_payload,
    sha256_hex,
    utc_now,
)

GENESIS_PREV_HASH = "0" * 64


class EvidenceStoreError(Exception):
    """Base error for EvidenceStore operations."""


class TenantAccessDeniedError(PermissionError):
    """Raised when an actor or tenant scope lacks permission to read/export an artifact."""


class EvidenceTamperingError(EvidenceStoreError):
    """Raised when blob decryption, digest check, or hash-chain verification detects tampering."""


class RetentionLockedError(EvidenceStoreError):
    """Raised when attempting to delete an artifact under active retention or legal hold."""


class StoredEvidenceRecord(BaseModel):
    """Metadata record persisted alongside an encrypted evidence artifact."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    organization_id: str
    project_id: str
    scan_id: str
    finding_id: str | None = None
    tier: EvidenceTier = EvidenceTier.E1_SOURCE_CODE
    content_type: str = "application/json"
    storage_uri: str
    blob_key: str
    encryption_algorithm: Literal["AES-256-GCM", "FERNET"] = "AES-256-GCM"
    plaintext_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    ciphertext_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    size_bytes: int
    retention: RetentionMetadata = Field(default_factory=RetentionMetadata)
    purged: bool = False
    purged_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)


class ChainEntry(BaseModel):
    """Single entry in the hash-chained tamper-evident evidence ledger."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(..., ge=0)
    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: str
    action: Literal["INGEST", "EXPORT", "RETENTION_PURGE", "VERIFY"]
    organization_id: str
    project_id: str
    evidence_id: str
    blob_digest_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    ciphertext_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    prev_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    entry_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")

    @staticmethod
    def compute_entry_hash(
        *,
        seq: int,
        event_id: str,
        timestamp: str,
        action: str,
        organization_id: str,
        project_id: str,
        evidence_id: str,
        blob_digest_sha256: str,
        ciphertext_sha256: str,
        prev_hash: str,
    ) -> str:
        canonical = json.dumps(
            {
                "seq": seq,
                "event_id": event_id,
                "timestamp": timestamp,
                "action": action,
                "organization_id": organization_id,
                "project_id": project_id,
                "evidence_id": evidence_id,
                "blob_digest_sha256": blob_digest_sha256,
                "ciphertext_sha256": ciphertext_sha256,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return sha256_hex(canonical)


class ChainVerificationResult(BaseModel):
    """Result of verifying chain linkage and encrypted blob integrity."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    entries_checked: int
    blobs_checked: int
    head_hash: str
    violations: list[str] = Field(default_factory=list)


class ObjectStorageBackend(ABC):
    """Abstract object storage interface supporting local FS and S3/MinIO."""

    @abstractmethod
    def put_object(self, key: str, data: bytes, metadata: dict[str, str] | None = None) -> str:
        """Persist encrypted bytes under key and return canonical storage URI."""

    @abstractmethod
    def get_object(self, key: str) -> bytes:
        """Retrieve encrypted bytes for key."""

    @abstractmethod
    def delete_object(self, key: str) -> None:
        """Remove encrypted object for key."""

    @abstractmethod
    def exists(self, key: str) -> bool:
        """Return True if object exists at key."""


class LocalFsObjectBackend(ObjectStorageBackend):
    """Local filesystem object backend with path-traversal protection and atomic writes."""

    def __init__(self, root_dir: Path | str) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_key(self, key: str) -> Path:
        clean_key = key.replace("\\", "/").lstrip("/")
        if ".." in Path(clean_key).parts or not clean_key:
            raise EvidenceStoreError(f"Unsafe storage key rejected: {key!r}")
        target = (self.root_dir / clean_key).resolve()
        try:
            target.relative_to(self.root_dir)
        except ValueError as exc:
            raise EvidenceStoreError(f"Path escape rejected for key: {key!r}") from exc
        if os.name == "nt":
            s = str(target)
            if len(s) >= 240 and not s.startswith("\\\\?\\"):
                return Path("\\\\?\\" + s)
        return target

    def put_object(self, key: str, data: bytes, metadata: dict[str, str] | None = None) -> str:
        target = self._resolve_key(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_name(f".t{uuid4().hex[:8]}")
        tmp_path.write_bytes(data)
        os.replace(tmp_path, target)
        uri_path = str(target).removeprefix("\\\\?\\").replace("\\", "/")
        return f"file://{uri_path}"

    def get_object(self, key: str) -> bytes:
        target = self._resolve_key(key)
        if not target.is_file():
            raise FileNotFoundError(f"Evidence blob missing at key: {key}")
        return target.read_bytes()

    def delete_object(self, key: str) -> None:
        target = self._resolve_key(key)
        if target.exists():
            target.unlink()

    def exists(self, key: str) -> bool:
        return self._resolve_key(key).is_file()


class S3MinioEvidenceBackend(ObjectStorageBackend):
    """S3 / MinIO object storage adapter enforcing tenant-prefixed keys and SSE metadata."""

    def __init__(
        self,
        *,
        bucket: str,
        endpoint_url: str | None = None,
        prefix: str = "evidence",
        sse_algorithm: str = "AES256",
        client: Any | None = None,
        allow_insecure_http_local: bool = False,
    ) -> None:
        if not bucket or not bucket.strip():
            raise ValueError("S3/MinIO bucket name must be non-empty.")
        if endpoint_url:
            lower = endpoint_url.strip().lower()
            is_local = lower.startswith(("http://localhost", "http://127.0.0.1"))
            if not lower.startswith("https://") and not (allow_insecure_http_local and is_local):
                raise ValueError("S3/MinIO endpoint_url must use https://.")
        self.bucket = bucket.strip()
        self.endpoint_url = endpoint_url
        self.prefix = prefix.strip("/")
        self.sse_algorithm = sse_algorithm
        self._client = client

    def _full_key(self, key: str) -> str:
        clean = key.replace("\\", "/").lstrip("/")
        if ".." in clean.split("/") or not clean:
            raise EvidenceStoreError(f"Unsafe S3 object key: {key!r}")
        return f"{self.prefix}/{clean}" if self.prefix else clean

    def _require_client(self) -> Any:
        if self._client is None:
            raise EvidenceStoreError("S3/MinIO client is not configured or initialized.")
        return self._client

    def put_object(self, key: str, data: bytes, metadata: dict[str, str] | None = None) -> str:
        client = self._require_client()
        obj_key = self._full_key(key)
        client.put_object(
            Bucket=self.bucket,
            Key=obj_key,
            Body=data,
            ServerSideEncryption=self.sse_algorithm,
            Metadata=metadata or {},
        )
        return f"s3://{self.bucket}/{obj_key}"

    def get_object(self, key: str) -> bytes:
        client = self._require_client()
        obj_key = self._full_key(key)
        resp = client.get_object(Bucket=self.bucket, Key=obj_key)
        body = resp["Body"]
        return body.read() if hasattr(body, "read") else bytes(body)

    def delete_object(self, key: str) -> None:
        client = self._require_client()
        obj_key = self._full_key(key)
        client.delete_object(Bucket=self.bucket, Key=obj_key)

    def exists(self, key: str) -> bool:
        client = self._require_client()
        obj_key = self._full_key(key)
        try:
            client.head_object(Bucket=self.bucket, Key=obj_key)
            return True
        except Exception:
            return False


class EvidenceStore(ABC):
    """Abstract interface for encrypted, redacted, hash-chained evidence persistence."""

    @abstractmethod
    def put_blob(
        self,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        payload: Any,
        finding_id: str | None = None,
        evidence_id: str | None = None,
        tier: EvidenceTier = EvidenceTier.E1_SOURCE_CODE,
        content_type: str = "application/json",
        retention: RetentionMetadata | None = None,
    ) -> StoredEvidenceRecord:
        """Redact, encrypt, hash, store, and chain-log an evidence payload."""

    @abstractmethod
    def get_blob(
        self,
        evidence_id: str,
        *,
        organization_id: str,
        project_id: str,
    ) -> Any:
        """Verify tenant ownership, decrypt, verify SHA-256 digests, and return redacted payload."""

    @abstractmethod
    def export_evidence(
        self,
        evidence_id: str,
        *,
        organization_id: str,
        project_id: str,
    ) -> dict[str, Any]:
        """Tenant-isolated export returning payload + metadata + digest provenance."""

    @abstractmethod
    def verify_chain(self, *, organization_id: str | None = None) -> ChainVerificationResult:
        """Verify hash-chain linkage and integrity of all stored blobs."""

    @abstractmethod
    def purge_expired(
        self,
        *,
        organization_id: str,
        project_id: str,
        as_of: datetime | None = None,
    ) -> list[str]:
        """Purge expired blobs not under legal hold while preserving hash-chain continuity."""


class LocalEncryptedFsEvidenceStore(EvidenceStore):
    """Encrypted local filesystem evidence store using AES-256-GCM or Fernet + hash chain."""

    def __init__(
        self,
        root_dir: Path | str,
        *,
        encryption_key: bytes | None = None,
        algorithm: Literal["AES-256-GCM", "FERNET"] = "AES-256-GCM",
        backend: ObjectStorageBackend | None = None,
    ) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.algorithm: Literal["AES-256-GCM", "FERNET"] = algorithm
        self.backend = backend or LocalFsObjectBackend(self.root_dir / "blobs")
        self._meta_dir = self.root_dir / "metadata"
        self._meta_dir.mkdir(parents=True, exist_ok=True)
        self._chain_path = self.root_dir / "chain.jsonl"

        if encryption_key is None:
            key_file = self.root_dir / ".store.key"
            if key_file.exists():
                encryption_key = base64.urlsafe_b64decode(key_file.read_bytes())
            else:
                encryption_key = os.urandom(32)
                key_file.write_bytes(base64.urlsafe_b64encode(encryption_key))

        if len(encryption_key) == 44 and algorithm == "FERNET":
            self._fernet_key = encryption_key
            self._aes_key = hashlib.sha256(encryption_key).digest()
        else:
            if len(encryption_key) != 32:
                self._aes_key = hashlib.sha256(encryption_key).digest()
            else:
                self._aes_key = encryption_key
            self._fernet_key = base64.urlsafe_b64encode(self._aes_key)

        self._aesgcm = AESGCM(self._aes_key)
        self._fernet = Fernet(self._fernet_key)

    @staticmethod
    def _aad(organization_id: str, project_id: str, evidence_id: str, plaintext_sha256: str) -> bytes:
        return f"{organization_id}|{project_id}|{evidence_id}|{plaintext_sha256}".encode("utf-8")

    def _encrypt(self, plaintext: bytes, *, aad: bytes) -> bytes:
        if self.algorithm == "FERNET":
            return self._fernet.encrypt(plaintext)
        nonce = os.urandom(12)
        return nonce + self._aesgcm.encrypt(nonce, plaintext, aad)

    def _decrypt(self, ciphertext: bytes, *, algorithm: str, aad: bytes) -> bytes:
        try:
            if algorithm == "FERNET":
                return self._fernet.decrypt(ciphertext)
            if len(ciphertext) < 13:
                raise EvidenceTamperingError("Encrypted evidence blob is truncated.")
            nonce, body = ciphertext[:12], ciphertext[12:]
            return self._aesgcm.decrypt(nonce, body, aad)
        except InvalidToken as exc:
            raise EvidenceTamperingError("Fernet integrity verification failed (blob tampered or wrong key).") from exc
        except EvidenceTamperingError:
            raise
        except Exception as exc:
            raise EvidenceTamperingError(f"Authenticated decryption failed: {exc}") from exc

    @staticmethod
    def _serialize_payload(payload: Any, content_type: str) -> bytes:
        redacted = redact_payload(payload)
        if isinstance(redacted, bytes):
            return redacted
        if isinstance(redacted, str) and content_type != "application/json":
            return redacted.encode("utf-8")
        return json.dumps(redacted, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")

    @staticmethod
    def _deserialize_payload(plaintext: bytes, content_type: str) -> Any:
        text = plaintext.decode("utf-8")
        if content_type == "application/json":
            return json.loads(text)
        return text

    def _meta_path(self, evidence_id: str) -> Path:
        safe_id = os.path.basename(evidence_id)
        if safe_id != evidence_id or not safe_id:
            raise EvidenceStoreError("Invalid evidence_id")
        return self._meta_dir / f"{safe_id}.json"

    def _load_metadata(self, evidence_id: str) -> StoredEvidenceRecord:
        path = self._meta_path(evidence_id)
        if not path.is_file():
            raise TenantAccessDeniedError("Evidence artifact not found.")
        return StoredEvidenceRecord.model_validate_json(path.read_text(encoding="utf-8"))

    def _save_metadata(self, record: StoredEvidenceRecord) -> None:
        path = self._meta_path(record.evidence_id)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(record.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def _read_chain(self) -> list[ChainEntry]:
        if not self._chain_path.exists():
            return []
        entries: list[ChainEntry] = []
        for line_no, line in enumerate(self._chain_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                entries.append(ChainEntry.model_validate_json(line))
            except Exception as exc:
                raise EvidenceTamperingError(f"Corrupt chain entry at line {line_no}: {exc}") from exc
        return entries

    def _append_chain(
        self,
        *,
        action: Literal["INGEST", "EXPORT", "RETENTION_PURGE", "VERIFY"],
        organization_id: str,
        project_id: str,
        evidence_id: str,
        blob_digest_sha256: str,
        ciphertext_sha256: str,
    ) -> ChainEntry:
        entries = self._read_chain()
        seq = len(entries)
        prev_hash = entries[-1].entry_hash if entries else GENESIS_PREV_HASH
        ts = utc_now().isoformat()
        ev_id = str(uuid4())
        entry_hash = ChainEntry.compute_entry_hash(
            seq=seq,
            event_id=ev_id,
            timestamp=ts,
            action=action,
            organization_id=organization_id,
            project_id=project_id,
            evidence_id=evidence_id,
            blob_digest_sha256=blob_digest_sha256,
            ciphertext_sha256=ciphertext_sha256,
            prev_hash=prev_hash,
        )
        entry = ChainEntry(
            seq=seq,
            event_id=ev_id,
            timestamp=ts,
            action=action,
            organization_id=organization_id,
            project_id=project_id,
            evidence_id=evidence_id,
            blob_digest_sha256=blob_digest_sha256,
            ciphertext_sha256=ciphertext_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        with self._chain_path.open("a", encoding="utf-8") as fh:
            fh.write(entry.model_dump_json() + "\n")
        return entry

    def put_blob(
        self,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        payload: Any,
        finding_id: str | None = None,
        evidence_id: str | None = None,
        tier: EvidenceTier = EvidenceTier.E1_SOURCE_CODE,
        content_type: str = "application/json",
        retention: RetentionMetadata | None = None,
    ) -> StoredEvidenceRecord:
        if not organization_id or not project_id or not scan_id:
            raise ValueError("organization_id, project_id, and scan_id are mandatory for tenant-scoped storage.")
        ev_id = evidence_id or str(uuid4())
        plaintext = self._serialize_payload(payload, content_type)
        plaintext_digest = sha256_hex(plaintext)
        aad = self._aad(organization_id, project_id, ev_id, plaintext_digest)
        ciphertext = self._encrypt(plaintext, aad=aad)
        ciphertext_digest = sha256_hex(ciphertext)

        blob_key = f"orgs/{organization_id}/projects/{project_id}/evidence/{ev_id}.enc"
        uri = self.backend.put_object(
            blob_key,
            ciphertext,
            metadata={
                "organization_id": organization_id,
                "project_id": project_id,
                "plaintext_sha256": plaintext_digest,
            },
        )
        record = StoredEvidenceRecord(
            evidence_id=ev_id,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            finding_id=finding_id,
            tier=tier,
            content_type=content_type,
            storage_uri=uri,
            blob_key=blob_key,
            encryption_algorithm=self.algorithm,
            plaintext_sha256=plaintext_digest,
            ciphertext_sha256=ciphertext_digest,
            size_bytes=len(plaintext),
            retention=retention or RetentionMetadata(),
        )
        self._save_metadata(record)
        self._append_chain(
            action="INGEST",
            organization_id=organization_id,
            project_id=project_id,
            evidence_id=ev_id,
            blob_digest_sha256=plaintext_digest,
            ciphertext_sha256=ciphertext_digest,
        )
        return record

    def get_metadata(
        self,
        evidence_id: str,
        *,
        organization_id: str,
        project_id: str,
    ) -> StoredEvidenceRecord:
        record = self._load_metadata(evidence_id)
        if record.organization_id != organization_id or record.project_id != project_id:
            raise TenantAccessDeniedError("Cross-tenant access to evidence artifact denied.")
        return record

    def get_blob(
        self,
        evidence_id: str,
        *,
        organization_id: str,
        project_id: str,
    ) -> Any:
        record = self.get_metadata(evidence_id, organization_id=organization_id, project_id=project_id)
        if record.purged:
            raise FileNotFoundError(f"Evidence artifact {evidence_id} was purged under retention policy.")
        if not self.backend.exists(record.blob_key):
            raise EvidenceTamperingError(f"Evidence blob missing for active record {evidence_id}.")
        ciphertext = self.backend.get_object(record.blob_key)
        actual_ct_digest = sha256_hex(ciphertext)
        if actual_ct_digest != record.ciphertext_sha256:
            raise EvidenceTamperingError(
                f"Ciphertext SHA-256 mismatch for {evidence_id}: expected {record.ciphertext_sha256}, got {actual_ct_digest}."
            )
        aad = self._aad(record.organization_id, record.project_id, record.evidence_id, record.plaintext_sha256)
        plaintext = self._decrypt(ciphertext, algorithm=record.encryption_algorithm, aad=aad)
        actual_pt_digest = sha256_hex(plaintext)
        if actual_pt_digest != record.plaintext_sha256:
            raise EvidenceTamperingError(
                f"Plaintext SHA-256 mismatch for {evidence_id}: expected {record.plaintext_sha256}, got {actual_pt_digest}."
            )
        return self._deserialize_payload(plaintext, record.content_type)

    def export_evidence(
        self,
        evidence_id: str,
        *,
        organization_id: str,
        project_id: str,
    ) -> dict[str, Any]:
        record = self.get_metadata(evidence_id, organization_id=organization_id, project_id=project_id)
        payload = self.get_blob(evidence_id, organization_id=organization_id, project_id=project_id)
        self._append_chain(
            action="EXPORT",
            organization_id=organization_id,
            project_id=project_id,
            evidence_id=evidence_id,
            blob_digest_sha256=record.plaintext_sha256,
            ciphertext_sha256=record.ciphertext_sha256,
        )
        return {
            "evidence_id": record.evidence_id,
            "organization_id": record.organization_id,
            "project_id": record.project_id,
            "scan_id": record.scan_id,
            "finding_id": record.finding_id,
            "tier": record.tier.value,
            "plaintext_sha256": record.plaintext_sha256,
            "ciphertext_sha256": record.ciphertext_sha256,
            "retention": record.retention.model_dump(mode="json"),
            "payload": payload,
        }

    def authorize_and_get_blob(
        self,
        db: Session,
        *,
        principal: AuthenticatedPrincipal | None,
        evidence_id: str,
        organization_id: str,
        project_id: str,
    ) -> Any:
        """Enforce central default-deny RBAC (Permission.EVIDENCE_READ) before reading blob."""
        if principal is None:
            raise TenantAccessDeniedError("Authentication required to read evidence.")
        try:
            require_authorized(
                db,
                AuthorizationRequest(
                    principal=principal,
                    permission=Permission.EVIDENCE_READ,
                    organization_id=organization_id,
                    project_id=project_id,
                    resource_type="evidence",
                    resource_id=evidence_id,
                ),
                not_found_on_deny=True,
            )
        except AuthorizationDeniedError as exc:
            raise TenantAccessDeniedError("Unauthorized evidence read denied.") from exc
        return self.get_blob(evidence_id, organization_id=organization_id, project_id=project_id)

    def authorize_and_export_evidence(
        self,
        db: Session,
        *,
        principal: AuthenticatedPrincipal | None,
        evidence_id: str,
        organization_id: str,
        project_id: str,
    ) -> dict[str, Any]:
        """Enforce central default-deny RBAC (Permission.EVIDENCE_EXPORT) before exporting."""
        if principal is None:
            raise TenantAccessDeniedError("Authentication required to export evidence.")
        try:
            require_authorized(
                db,
                AuthorizationRequest(
                    principal=principal,
                    permission=Permission.EVIDENCE_EXPORT,
                    organization_id=organization_id,
                    project_id=project_id,
                    resource_type="evidence",
                    resource_id=evidence_id,
                ),
                not_found_on_deny=True,
            )
        except AuthorizationDeniedError as exc:
            raise TenantAccessDeniedError("Unauthorized evidence export denied.") from exc
        return self.export_evidence(evidence_id, organization_id=organization_id, project_id=project_id)

    def list_evidence_ids(
        self,
        *,
        organization_id: str,
        project_id: str,
    ) -> list[str]:
        """Return only evidence IDs owned by the specified (organization_id, project_id)."""
        owned: list[str] = []
        for meta_file in sorted(self._meta_dir.glob("*.json")):
            rec = StoredEvidenceRecord.model_validate_json(meta_file.read_text(encoding="utf-8"))
            if rec.organization_id == organization_id and rec.project_id == project_id:
                owned.append(rec.evidence_id)
        return owned

    def to_evidence_reference(
        self,
        record: StoredEvidenceRecord,
        *,
        redacted_excerpt: str = "",
    ) -> EvidenceReference:
        return EvidenceReference(
            evidence_id=record.evidence_id,
            storage_uri=record.storage_uri,
            artifact_digest_sha256=record.plaintext_sha256,
            tier=record.tier,
            redacted_excerpt=redacted_excerpt,
            content_type=record.content_type,
        )

    def purge_expired(
        self,
        *,
        organization_id: str,
        project_id: str,
        as_of: datetime | None = None,
    ) -> list[str]:
        cutoff = as_of or utc_now()
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=timezone.utc)
        purged_ids: list[str] = []
        for ev_id in self.list_evidence_ids(organization_id=organization_id, project_id=project_id):
            rec = self.get_metadata(ev_id, organization_id=organization_id, project_id=project_id)
            if rec.purged or rec.retention.legal_hold or rec.retention.retain_until is None:
                continue
            retain_until = rec.retention.retain_until
            if retain_until.tzinfo is None:
                retain_until = retain_until.replace(tzinfo=timezone.utc)
            if retain_until <= cutoff:
                self.backend.delete_object(rec.blob_key)
                rec.purged = True
                rec.purged_at = cutoff
                self._save_metadata(rec)
                self._append_chain(
                    action="RETENTION_PURGE",
                    organization_id=organization_id,
                    project_id=project_id,
                    evidence_id=ev_id,
                    blob_digest_sha256=rec.plaintext_sha256,
                    ciphertext_sha256=rec.ciphertext_sha256,
                )
                purged_ids.append(ev_id)
        return purged_ids

    def verify_chain(self, *, organization_id: str | None = None) -> ChainVerificationResult:
        violations: list[str] = []
        try:
            entries = self._read_chain()
        except EvidenceTamperingError as exc:
            return ChainVerificationResult(
                valid=False,
                entries_checked=0,
                blobs_checked=0,
                head_hash=GENESIS_PREV_HASH,
                violations=[str(exc)],
            )

        expected_prev = GENESIS_PREV_HASH
        active_ingests: dict[str, ChainEntry] = {}
        purged_set: set[str] = set()

        for idx, entry in enumerate(entries):
            if entry.seq != idx:
                violations.append(f"Sequence gap/mismatch at index {idx}: got seq={entry.seq}")
            if entry.prev_hash != expected_prev:
                violations.append(
                    f"Broken prev_hash link at seq={entry.seq}: expected {expected_prev}, got {entry.prev_hash}"
                )
            recomputed = ChainEntry.compute_entry_hash(
                seq=entry.seq,
                event_id=entry.event_id,
                timestamp=entry.timestamp,
                action=entry.action,
                organization_id=entry.organization_id,
                project_id=entry.project_id,
                evidence_id=entry.evidence_id,
                blob_digest_sha256=entry.blob_digest_sha256,
                ciphertext_sha256=entry.ciphertext_sha256,
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                violations.append(
                    f"Chain entry hash tampered at seq={entry.seq}: expected {recomputed}, got {entry.entry_hash}"
                )
            expected_prev = entry.entry_hash

            if entry.action == "INGEST":
                active_ingests[entry.evidence_id] = entry
            elif entry.action == "RETENTION_PURGE":
                purged_set.add(entry.evidence_id)

        blobs_checked = 0
        for ev_id, ingest_entry in active_ingests.items():
            if organization_id and ingest_entry.organization_id != organization_id:
                continue
            if ev_id in purged_set:
                continue
            blobs_checked += 1
            try:
                rec = self._load_metadata(ev_id)
            except Exception as exc:
                violations.append(f"Missing or unreadable metadata for {ev_id}: {exc}")
                continue
            if rec.plaintext_sha256 != ingest_entry.blob_digest_sha256:
                violations.append(
                    f"Metadata plaintext digest mismatch for {ev_id}: chain={ingest_entry.blob_digest_sha256}, meta={rec.plaintext_sha256}"
                )
            if rec.ciphertext_sha256 != ingest_entry.ciphertext_sha256:
                violations.append(
                    f"Metadata ciphertext digest mismatch for {ev_id}: chain={ingest_entry.ciphertext_sha256}, meta={rec.ciphertext_sha256}"
                )
            try:
                self.get_blob(
                    ev_id,
                    organization_id=rec.organization_id,
                    project_id=rec.project_id,
                )
            except Exception as exc:
                violations.append(f"Blob integrity failure for {ev_id}: {exc}")

        return ChainVerificationResult(
            valid=len(violations) == 0,
            entries_checked=len(entries),
            blobs_checked=blobs_checked,
            head_hash=entries[-1].entry_hash if entries else GENESIS_PREV_HASH,
            violations=violations,
        )
