"""Base contract, target/SSRF gates, and WO-04 canonical normalization for WO-10 engines (E17-E20).

Permanent invariants enforced:
- Tool crash, timeout, unexpected exit code, or malformed output ALWAYS normalizes to
  EvidenceState.ERROR (never Pass).
- Unverified ownership, missing consent, SSRF block, limit exceeded, cancellation, or
  inactive/unavailable engine ALWAYS normalizes to EvidenceState.NOT_VERIFIED (never Pass).
- `allow_loopback_fixture=True` is strictly restricted to canonical loopback hosts
  (`localhost`, `127.0.0.1`, `::1`) whose resolved addresses are all loopback; private
  RFC1918/link-local/metadata/non-canonical numeric/government targets remain blocked.
- All outputs, snippets, titles, descriptions, errors, and metadata are scrubbed at the
  parser boundary with `[REDACTED:<type>]` before CanonicalFinding materialization.
"""
from __future__ import annotations

import ipaddress
import json
import socket
from abc import ABC, abstractmethod
from typing import Any, Literal, Sequence
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.core.errors import (
    ConsentRequiredError,
    QuotaExceededError,
    SSRFBlockedError,
    TargetNotVerifiedError,
)
from app.core.safe_fetch import (
    BLOCKED_DOMAIN_SUFFIXES,
    assert_safe_target_url,
    is_noncanonical_numeric_ip,
    resolve_and_pin_destination,
)
from app.evidence.normalizers import (
    NormalizedAdapterResult,
    canonicalize_rule_id,
    compute_finding_fingerprint,
    normalize_endpoint,
    normalize_file_path,
)
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    CanonicalObservation,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    RemediationStatusRecord,
    RetentionMetadata,
    VerificationStatusRecord,
    redact_evidence_text,
    redact_payload,
    sha256_hex,
)
from app.execution.engine_registry import EngineRegistry, EngineState

PerfResilienceEngineId = Literal["E17", "E18", "E19", "E20"]

LOOPBACK_FIXTURE_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})

_ERROR_STATUSES = frozenset({"FAILED", "FAIL_EXECUTION", "ERROR", "TIMEOUT", "CRASH", "MALFORMED"})
_UNAVAILABLE_STATUSES = frozenset(
    {"NOT_VERIFIED", "UNVERIFIED", "UNAVAILABLE", "MISSING", "SKIPPED", "DISABLED", "DENIED", "CANCELLED"}
)

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "ERROR": Severity.HIGH,
    "SERIOUS": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "MODERATE": Severity.MEDIUM,
    "WARNING": Severity.MEDIUM,
    "WARN": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "MINOR": Severity.LOW,
    "INFO": Severity.INFO,
    "NOTE": Severity.INFO,
}

_CONFIDENCE_MAP: dict[str, Confidence] = {
    "CONFIRMED": Confidence.CONFIRMED,
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
    "EXPERIMENTAL": Confidence.EXPERIMENTAL,
}


class LoadLimitExceededError(QuotaExceededError):
    """Raised when requested load parameters exceed approved traffic limits or hard caps."""

    def __init__(self, message: str = "Requested load parameters exceed approved limits", details: Any = None):
        super().__init__(message=message, details=details)


class PerfResilienceFailureSemantics(BaseModel):
    """Explicit failure-to-EvidenceState contract for E17, E18, E19, and E20."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    on_crash: EvidenceState = EvidenceState.ERROR
    on_timeout: EvidenceState = EvidenceState.ERROR
    on_malformed_output: EvidenceState = EvidenceState.ERROR
    on_tool_unavailable: EvidenceState = EvidenceState.NOT_VERIFIED
    on_target_unverified: EvidenceState = EvidenceState.NOT_VERIFIED
    on_consent_missing: EvidenceState = EvidenceState.NOT_VERIFIED
    on_ssrf_blocked: EvidenceState = EvidenceState.NOT_VERIFIED
    on_limit_exceeded: EvidenceState = EvidenceState.NOT_VERIFIED
    on_cancelled: EvidenceState = EvidenceState.NOT_VERIFIED
    never_pass_on_error_or_missing: Literal[True] = True


DEFAULT_PERF_RESILIENCE_FAILURE_SEMANTICS: dict[str, str] = {
    "crash": EvidenceState.ERROR.value,
    "timeout": EvidenceState.ERROR.value,
    "malformed_output": EvidenceState.ERROR.value,
    "tool_missing": EvidenceState.NOT_VERIFIED.value,
    "target_unverified": EvidenceState.NOT_VERIFIED.value,
    "consent_missing": EvidenceState.NOT_VERIFIED.value,
    "ssrf_blocked": EvidenceState.NOT_VERIFIED.value,
    "limit_exceeded": EvidenceState.NOT_VERIFIED.value,
    "cancelled": EvidenceState.NOT_VERIFIED.value,
}


class PerfResilienceExecutionResult(BaseModel):
    """Structured raw result produced by an E17, E18, E19, or E20 adapter run."""

    model_config = ConfigDict(extra="forbid")

    engine_id: PerfResilienceEngineId
    tool_name: str
    version: str
    status: Literal["COMPLETED", "FAILED", "TIMEOUT", "NOT_VERIFIED", "NOT_APPLICABLE", "MALFORMED", "CANCELLED"]
    exit_code: int | None = 0
    error_code: str | None = None
    error_message: str | None = None
    execution_ref: str | None = None
    duration_ms: int = 0
    records: list[dict[str, Any]] = Field(default_factory=list)
    raw_payload: Any = None
    metadata: dict[str, Any] = Field(default_factory=dict)


def coerce_severity(val: Any, default: Severity = Severity.MEDIUM) -> Severity:
    if isinstance(val, Severity):
        return val
    if val is None:
        return default
    return _SEVERITY_MAP.get(str(val).strip().upper(), default)


def coerce_confidence(val: Any, default: Confidence = Confidence.HIGH) -> Confidence:
    if isinstance(val, Confidence):
        return val
    if val is None:
        return default
    return _CONFIDENCE_MAP.get(str(val).strip().upper(), default)


def _is_verified_loopback_host(host_clean: str, port: int) -> bool:
    """Return True iff host_clean is in LOOPBACK_FIXTURE_HOSTS and resolves strictly to loopback."""
    if host_clean not in LOOPBACK_FIXTURE_HOSTS:
        return False
    try:
        ip_obj = ipaddress.ip_address(host_clean)
        return ip_obj.is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host_clean, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    addresses = [info[4][0] for info in infos]
    if not addresses:
        return False
    for addr in addresses:
        try:
            ip_obj = ipaddress.ip_address(addr)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            if not ip_obj.is_loopback:
                return False
        except ValueError:
            return False
    return True


def verify_perf_target_prerequisites(
    *,
    action_label: str,
    target_url: str,
    target_verified: bool,
    consent_recorded: bool,
    allowed_hosts: Sequence[str] | None = None,
    allow_loopback_fixture: bool = False,
    raise_on_refusal: bool = False,
) -> tuple[bool, str | None]:
    """Enforce verified ownership, recorded consent, and anti-SSRF before any performance/resilience test.

    When `allow_loopback_fixture=True`, ONLY canonical loopback hosts (`localhost`, `127.0.0.1`, `::1`)
    whose resolved IP(s) are strictly loopback are permitted; private RFC1918, metadata,
    non-canonical numeric, and restricted government/military domains remain blocked.
    """
    if not target_verified:
        msg = f"Refused {action_label}: target ownership is not verified."
        if raise_on_refusal:
            raise TargetNotVerifiedError(msg)
        return False, msg
    if not consent_recorded:
        msg = f"Refused {action_label}: recorded consent is missing."
        if raise_on_refusal:
            raise ConsentRequiredError(msg)
        return False, msg

    cleaned = (target_url or "").strip()
    if not cleaned:
        msg = f"Refused {action_label}: target URL is empty."
        if raise_on_refusal:
            raise SSRFBlockedError(msg)
        return False, msg

    try:
        parsed = urlparse(cleaned)
        port = parsed.port
    except (ValueError, UnicodeError):
        msg = f"Refused {action_label}: malformed target URL."
        if raise_on_refusal:
            raise SSRFBlockedError(msg)
        return False, msg

    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        msg = f"Refused {action_label}: invalid or disallowed URL scheme/host."
        if raise_on_refusal:
            raise SSRFBlockedError(msg)
        return False, msg

    if parsed.username is not None or parsed.password is not None or port == 0:
        msg = f"Refused {action_label}: credentials or port 0 in URL are strictly prohibited."
        if raise_on_refusal:
            raise SSRFBlockedError(msg)
        return False, msg

    host_clean = parsed.hostname.lower().strip().rstrip(".")
    if is_noncanonical_numeric_ip(host_clean):
        msg = f"Refused {action_label}: non-canonical numeric IP '{host_clean}' is prohibited."
        if raise_on_refusal:
            raise SSRFBlockedError(msg)
        return False, msg

    if any(host_clean == d.lstrip(".") or host_clean.endswith(d) for d in BLOCKED_DOMAIN_SUFFIXES):
        msg = f"Refused {action_label}: government/military domain '{host_clean}' is blocked."
        if raise_on_refusal:
            raise SSRFBlockedError(msg)
        return False, msg

    if allow_loopback_fixture and host_clean in LOOPBACK_FIXTURE_HOSTS:
        if allowed_hosts is not None:
            allowed_norm = [h.lower().strip().rstrip(".") for h in allowed_hosts]
            if host_clean not in allowed_norm:
                msg = f"Refused {action_label}: loopback host '{host_clean}' is not in allowed_hosts."
                if raise_on_refusal:
                    raise SSRFBlockedError(msg)
                return False, msg
        effective_port = port or (443 if parsed.scheme.lower() == "https" else 80)
        if not _is_verified_loopback_host(host_clean, effective_port):
            msg = f"Refused {action_label}: loopback host '{host_clean}' failed loopback address verification."
            if raise_on_refusal:
                raise SSRFBlockedError(msg)
            return False, msg
        return True, None

    try:
        assert_safe_target_url(cleaned, allowed_hosts=allowed_hosts)
    except SSRFBlockedError as exc:
        if raise_on_refusal:
            raise
        return False, str(exc)

    return True, None


def resolve_perf_destination(
    url: str,
    *,
    allowed_hosts: Sequence[str] | None = None,
    allow_loopback_fixture: bool = False,
) -> tuple[httpx.URL, httpx.URL, str]:
    """Resolve and pin an outbound URL, supporting strict loopback fixtures including ::1."""
    origin = httpx.URL(url)
    host = origin.raw_host.decode("ascii").rstrip(".").lower()
    if allow_loopback_fixture and host in ("127.0.0.1", "::1"):
        if origin.fragment or origin.username or origin.password:
            raise SSRFBlockedError("Outbound URL must not contain credentials or fragments.")
        if origin.scheme.lower() not in ("http", "https"):
            raise SSRFBlockedError(f"Scheme '{origin.scheme}' not allowed.")
        if allowed_hosts is not None:
            allowed_norm = [h.lower().strip().rstrip(".") for h in allowed_hosts]
            if host not in allowed_norm:
                raise SSRFBlockedError(f"Host '{host}' is not in the allowed list.")
        return origin, origin, host
    return resolve_and_pin_destination(
        url,
        allowed_hosts=allowed_hosts,
        allow_localhost_loopback=allow_loopback_fixture,
    )


class BasePerfResilienceAdapter(ABC):
    """Shared base adapter for E17 (Load), E18 (Lighthouse), E19 (axe-core), and E20 (Resilience)."""

    engine_id: PerfResilienceEngineId
    tool_name: str
    version: str = "1.0.0"
    timeout_seconds: int = 60
    default_tier: EvidenceTier = EvidenceTier.E5_RUNTIME_TEST
    validation_method: str = "perf_resilience_adapter"
    valid_exit_codes: frozenset[int] = frozenset({0, 1})
    failure_semantics: dict[str, str] = dict(DEFAULT_PERF_RESILIENCE_FAILURE_SEMANTICS)
    semantics_model: PerfResilienceFailureSemantics = PerfResilienceFailureSemantics()

    def capability_descriptor(self) -> dict[str, Any]:
        """Return declared engine metadata, timeout, and failure semantics."""
        return {
            "engine_id": self.engine_id,
            "tool_name": self.tool_name,
            "version": self.version,
            "timeout_seconds": self.timeout_seconds,
            "failure_semantics": dict(self.failure_semantics),
        }

    def check_capability(
        self,
        registry: EngineRegistry | None = None,
        *,
        require_active: bool = True,
    ) -> tuple[bool, EngineState, str]:
        """Verify engine state against the authoritative EngineRegistry."""
        reg = registry or EngineRegistry()
        entry = reg.get(self.engine_id)
        if require_active:
            if entry.state == EngineState.ACTIVE:
                return True, entry.state, f"Engine {self.engine_id} ({entry.name}) is active."
            return (
                False,
                entry.state,
                f"Engine {self.engine_id} ({entry.name}) is '{entry.state.value}', not 'active'.",
            )
        if entry.state in (EngineState.ACTIVE, EngineState.VERIFIED, EngineState.FIXTURE_ONLY):
            return True, entry.state, f"Engine {self.engine_id} ({entry.name}) permitted in '{entry.state.value}' mode."
        return False, entry.state, f"Engine {self.engine_id} ({entry.name}) is unavailable."

    def require_active_engine(self, registry: EngineRegistry | None = None) -> None:
        """Raise EngineNotActiveError if the engine is not ACTIVE in EngineRegistry."""
        reg = registry or EngineRegistry()
        reg.require_active(self.engine_id)

    @abstractmethod
    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        """Extract intermediate finding records from parsed payload.

        Must raise ValueError/TypeError/KeyError on malformed payloads so normalize() returns ERROR.
        """

    def _parse_raw_payload(self, raw_output: Any) -> tuple[Any, str | None]:
        if raw_output is None:
            return None, f"Missing raw output payload for {self.tool_name}."
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", errors="replace")
        if isinstance(raw_output, str):
            stripped = raw_output.strip()
            if not stripped:
                return None, f"Empty output payload for {self.tool_name}."
            try:
                return json.loads(stripped), None
            except json.JSONDecodeError as exc:
                return None, f"Malformed JSON output for {self.tool_name}: {exc}"
        return raw_output, None

    def _build_provenance(
        self,
        *,
        payload_for_digest: Any,
        repo_revision: str,
        environment: str,
        scope: str,
        execution_ref: str | None = None,
        fallback: bool = False,
    ) -> FindingProvenance:
        scrubbed = redact_payload(payload_for_digest)
        digest = sha256_hex(json.dumps(scrubbed, sort_keys=True, default=str))
        return FindingProvenance(
            engine_id=self.engine_id,
            tool_version=f"{self.tool_name}@{self.version}",
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            digest=digest,
            validation_method=self.validation_method,
            execution_ref=execution_ref,
            fallback=fallback,
        )

    def not_verified_result(
        self,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        reason: str,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
        execution_ref: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> NormalizedAdapterResult:
        """Return an honest NOT_VERIFIED result (never Pass)."""
        return self.normalize_canonical(
            PerfResilienceExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="NOT_VERIFIED",
                exit_code=None,
                error_message=redact_evidence_text(reason),
                execution_ref=execution_ref,
                metadata=redact_payload(dict(metadata or {})),
            ),
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            engine_available=False,
            execution_ref=execution_ref,
        )

    def error_result(
        self,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        reason: str,
        exit_code: int | None = 2,
        status: str = "FAILED",
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
        execution_ref: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> NormalizedAdapterResult:
        """Return an honest ERROR result (never Pass)."""
        return self.normalize_canonical(
            None,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=exit_code,
            status=status,
            error_message=redact_evidence_text(reason),
            engine_available=True,
            execution_ref=execution_ref,
            extra_metadata=metadata,
        )

    def _materialize_records(
        self,
        records: list[dict[str, Any]],
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        provenance: FindingProvenance,
        base_meta: dict[str, Any],
    ) -> tuple[list[CanonicalObservation], list[CanonicalFinding], list[EvidenceState], NormalizedAdapterResult | None]:
        observations: list[CanonicalObservation] = []
        findings: list[CanonicalFinding] = []
        states_seen: list[EvidenceState] = []

        for rec in records:
            if not isinstance(rec, dict):
                err = NormalizedAdapterResult(
                    adapter=self.tool_name,
                    engine_id=self.engine_id,
                    engine_version=self.version,
                    evidence_state=EvidenceState.ERROR,
                    provenance=provenance,
                    errors=[f"Malformed {self.tool_name} record: expected dict."],
                    applicable_checks=1,
                    assessed_checks=0,
                    metadata=base_meta,
                )
                return [], [], [], err

            clean_rec = redact_payload(rec)
            rule_id = str(clean_rec.get("rule_id") or f"{self.tool_name}.check")
            category = str(clean_rec.get("category") or "performance")
            cwes = [str(c) for c in (clean_rec.get("cwe_ids") or []) if c]
            owasps = [str(o) for o in (clean_rec.get("owasp_refs") or []) if o]
            controls = sorted(set(cwes + owasps + [str(c) for c in (clean_rec.get("compliance_controls") or []) if c]))

            file_path = normalize_file_path(clean_rec.get("file_path"))
            endpoint = normalize_endpoint(clean_rec.get("endpoint"))
            if not file_path and not endpoint:
                file_path = "<target>"

            start_line = clean_rec.get("start_line")
            end_line = clean_rec.get("end_line")
            if start_line is not None:
                start_line = max(0, int(start_line))
            if end_line is not None:
                end_line = max(start_line or 0, int(end_line))

            location = FindingLocation(
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                endpoint=endpoint,
                method=clean_rec.get("method"),
                symbol=clean_rec.get("symbol"),
            )
            canonical_rule = canonicalize_rule_id(rule_id, cwes, category)
            fingerprint = compute_finding_fingerprint(canonical_rule, asset_id, location)
            snippet = redact_evidence_text(clean_rec.get("snippet") or clean_rec.get("redacted_snippet") or "")

            rec_state_raw = clean_rec.get("evidence_state") or EvidenceState.FAIL
            rec_state = rec_state_raw if isinstance(rec_state_raw, EvidenceState) else EvidenceState(str(rec_state_raw))
            states_seen.append(rec_state)

            ev_id = str(uuid4())
            rec_meta = dict(clean_rec.get("metadata") or {})
            rec_meta.setdefault("engine_id", self.engine_id)
            rec_meta.setdefault("tool_name", self.tool_name)
            ev_payload = {
                "evidence_id": ev_id,
                "engine_id": self.engine_id,
                "tool_name": self.tool_name,
                "rule_id": rule_id,
                "location": location.model_dump(),
                "snippet": snippet,
                "metadata": rec_meta,
            }
            ev_digest = sha256_hex(json.dumps(ev_payload, sort_keys=True, default=str))
            tier_val = clean_rec.get("tier") or self.default_tier
            tier = tier_val if isinstance(tier_val, EvidenceTier) else EvidenceTier(str(tier_val))
            ev_ref = EvidenceReference(
                evidence_id=ev_id,
                storage_uri=f"evidence://{organization_id}/{project_id}/{ev_id}",
                artifact_digest_sha256=ev_digest,
                tier=tier,
                redacted_excerpt=snippet,
            )

            rec_prov = provenance.model_copy(update={"digest": ev_digest})
            severity = coerce_severity(clean_rec.get("severity"))
            confidence = coerce_confidence(clean_rec.get("confidence"))

            obs = CanonicalObservation(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                engine_id=self.engine_id,
                engine_version=f"{self.tool_name}@{self.version}",
                rule_id=rule_id,
                category=category,
                title=str(clean_rec.get("title") or rule_id),
                description=str(clean_rec.get("description") or ""),
                severity=severity,
                confidence=confidence,
                evidence_state=rec_state,
                location=location,
                redacted_snippet=snippet,
                compliance_controls=controls,
                provenance=rec_prov,
                evidence_references=[ev_ref],
                raw_metadata=rec_meta,
            )
            observations.append(obs)

            if rec_state not in (EvidenceState.PASS, EvidenceState.NOT_APPLICABLE):
                finding = CanonicalFinding(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    category=category,
                    title=obs.title,
                    description=obs.description,
                    severity=severity,
                    confidence=confidence,
                    evidence_state=rec_state,
                    validation_state=FindingLifecycleState.DISCOVERED,
                    engine_id=self.engine_id,
                    engine_version=f"{self.tool_name}@{self.version}",
                    rule_id=rule_id,
                    canonical_rule_id=canonical_rule,
                    location=location,
                    evidence_references=[ev_ref],
                    compliance_controls=controls,
                    verification_status=VerificationStatusRecord(
                        status="unverified",
                        method=rec_prov.validation_method,
                    ),
                    remediation_status=RemediationStatusRecord(status="open"),
                    provenance=rec_prov,
                    authorization=AuthorizationMetadata(
                        organization_id=organization_id,
                        project_id=project_id,
                    ),
                    retention=RetentionMetadata(),
                    fingerprint=fingerprint,
                    raw_artifact_digest=ev_digest,
                )
                findings.append(finding)

        return observations, findings, states_seen, None

    def normalize_canonical(
        self,
        raw_output: Any,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
        exit_code: int | None = 0,
        status: str | None = None,
        error_message: str | None = None,
        engine_available: bool = True,
        applicable: bool = True,
        fallback: bool = False,
        execution_ref: str | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> NormalizedAdapterResult:
        """Normalize raw output or PerfResilienceExecutionResult into WO-04 CanonicalFinding records."""
        status_upper = (status or "").strip().upper()
        extra_meta: dict[str, Any] = redact_payload(dict(extra_metadata or {}))
        pre_records: list[dict[str, Any]] = []

        if isinstance(raw_output, PerfResilienceExecutionResult):
            status_upper = raw_output.status.upper()
            exit_code = raw_output.exit_code
            error_message = raw_output.error_message or error_message
            execution_ref = raw_output.execution_ref or execution_ref
            extra_meta.update(redact_payload(dict(raw_output.metadata)))
            pre_records = list(raw_output.records)
            payload_source: Any = raw_output.records if raw_output.records else raw_output.raw_payload
            if payload_source is None and status_upper in ("COMPLETED", "CANCELLED", "NOT_VERIFIED"):
                payload_source = {"records": raw_output.records, "status": status_upper}
        else:
            payload_source = raw_output

        provenance = self._build_provenance(
            payload_for_digest=payload_source,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            execution_ref=execution_ref,
            fallback=fallback,
        )
        base_meta = {
            "engine_id": self.engine_id,
            "tool_name": self.tool_name,
            "timeout_seconds": self.timeout_seconds,
            "failure_semantics": dict(self.failure_semantics),
            **extra_meta,
        }

        # 1. Not applicable
        if not applicable or status_upper == "NOT_APPLICABLE":
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.NOT_APPLICABLE,
                provenance=provenance,
                applicable_checks=0,
                assessed_checks=0,
                metadata=base_meta,
            )

        # 2. Missing / unverified / unauthorized / cancelled -> NOT_VERIFIED, NEVER Pass
        if not engine_available or status_upper in _UNAVAILABLE_STATUSES:
            msg = redact_evidence_text(
                error_message or f"Engine {self.engine_id} ({self.tool_name}) is not verified or unavailable."
            )
            observations: list[CanonicalObservation] = []
            findings: list[CanonicalFinding] = []
            if pre_records:
                observations, findings, _, mat_err = self._materialize_records(
                    pre_records,
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    provenance=provenance,
                    base_meta=base_meta,
                )
                if mat_err is not None:
                    return mat_err
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.NOT_VERIFIED,
                observations=observations,
                findings=findings,
                provenance=provenance,
                errors=[msg],
                applicable_checks=max(1, len(pre_records)),
                assessed_checks=0,
                metadata=base_meta,
            )

        # 3. Crash / timeout / unexpected exit code -> ERROR, NEVER Pass
        if (
            status_upper in _ERROR_STATUSES
            or (exit_code is not None and exit_code not in self.valid_exit_codes)
            or (error_message and status_upper not in ("", "COMPLETED", "PASS", "OK"))
        ):
            msg = redact_evidence_text(
                error_message
                or f"Engine {self.engine_id} ({self.tool_name}) failed (status={status_upper or 'ERROR'}, exit_code={exit_code})."
            )
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.ERROR,
                provenance=provenance,
                errors=[msg],
                applicable_checks=1,
                assessed_checks=0,
                metadata={**base_meta, "exit_code": exit_code},
            )

        # 4. Parse & validate records (malformed -> ERROR, NEVER Pass)
        if isinstance(raw_output, PerfResilienceExecutionResult) and raw_output.records:
            records = list(raw_output.records)
        else:
            parsed, parse_err = self._parse_raw_payload(payload_source)
            if parse_err is not None:
                return NormalizedAdapterResult(
                    adapter=self.tool_name,
                    engine_id=self.engine_id,
                    engine_version=self.version,
                    evidence_state=EvidenceState.ERROR,
                    provenance=provenance,
                    errors=[redact_evidence_text(parse_err)],
                    applicable_checks=1,
                    assessed_checks=0,
                    metadata=base_meta,
                )
            try:
                records = self._extract_records(parsed)
            except (ValueError, TypeError, KeyError) as exc:
                return NormalizedAdapterResult(
                    adapter=self.tool_name,
                    engine_id=self.engine_id,
                    engine_version=self.version,
                    evidence_state=EvidenceState.ERROR,
                    provenance=provenance,
                    errors=[redact_evidence_text(f"Malformed {self.tool_name} output: {exc}")],
                    applicable_checks=1,
                    assessed_checks=0,
                    metadata=base_meta,
                )

        # 5. Zero records must NEVER be promoted to PASS (unknown/empty != Pass)
        if not records:
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.NOT_VERIFIED,
                provenance=provenance,
                errors=[f"No verified checks recorded for {self.engine_id} ({self.tool_name})."],
                applicable_checks=1,
                assessed_checks=0,
                metadata=base_meta,
            )

        # 6. Materialize CanonicalObservations & CanonicalFindings with parser-boundary redaction
        observations, findings, states_seen, mat_err = self._materialize_records(
            records,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            provenance=provenance,
            base_meta=base_meta,
        )
        if mat_err is not None:
            return mat_err

        if EvidenceState.ERROR in states_seen:
            overall_state = EvidenceState.ERROR
        elif EvidenceState.FAIL in states_seen:
            overall_state = EvidenceState.FAIL
        elif EvidenceState.POTENTIAL_GAP in states_seen:
            overall_state = EvidenceState.POTENTIAL_GAP
        elif EvidenceState.NOT_VERIFIED in states_seen:
            overall_state = EvidenceState.NOT_VERIFIED
        elif EvidenceState.UPCOMING in states_seen:
            overall_state = EvidenceState.UPCOMING
        elif all(s == EvidenceState.NOT_APPLICABLE for s in states_seen):
            overall_state = EvidenceState.NOT_APPLICABLE
        else:
            overall_state = EvidenceState.NOT_VERIFIED if fallback else EvidenceState.PASS

        return NormalizedAdapterResult(
            adapter=self.tool_name,
            engine_id=self.engine_id,
            engine_version=self.version,
            evidence_state=overall_state,
            observations=observations,
            findings=findings,
            provenance=provenance,
            applicable_checks=len(records),
            assessed_checks=(
                0 if overall_state in (EvidenceState.ERROR, EvidenceState.NOT_VERIFIED) else len(records)
            ),
            metadata=base_meta,
        )
