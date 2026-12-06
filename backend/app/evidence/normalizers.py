"""Scanner-output normalizers for all supported adapters (WO-04).

Honesty invariants:
- Tool crash, timeout, non-zero failure exit, or malformed output MUST yield EvidenceState.ERROR, never Pass.
- Missing/unavailable engine, missing lockfile, or unverified target MUST yield EvidenceState.NOT_VERIFIED, never Pass.
- All raw snippets, titles, descriptions, and metadata are redacted at the parser boundary before model creation.
"""
from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.core.domain_enums import Confidence, EvidenceTier, Severity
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

_SEVERITY_ALIASES: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "MODERATE": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
    "INFORMATIONAL": Severity.INFO,
    "NOTE": Severity.INFO,
}

_CONFIDENCE_ALIASES: dict[str, Confidence] = {
    "CONFIRMED": Confidence.CONFIRMED,
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
    "EXPERIMENTAL": Confidence.EXPERIMENTAL,
}

_ERROR_STATUSES = frozenset(
    {"FAILED", "FAIL_EXECUTION", "ERROR", "TIMEOUT", "CRASH", "MALFORMED", "PREEXISTING_REPORT"}
)
_UNAVAILABLE_STATUSES = frozenset(
    {"NOT_VERIFIED", "UNVERIFIED", "UNAVAILABLE", "MISSING", "SKIPPED", "DISABLED", "NO_LOCKFILE"}
)

# Canonical rule equivalence map so cross-tool findings share a canonical rule identifier.
_CANONICAL_RULE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(sql[-_.]?injection|sqli|\bB608\b|\bCWE-89\b)", re.I), "CWE-89"),
    (re.compile(r"(command[-_.]?injection|subprocess|os\.system|\bB602\b|\bB605\b|\bCWE-78\b)", re.I), "CWE-78"),
    (re.compile(r"(\bxss\b|cross[-_.]?site[-_.]?script|\bCWE-79\b)", re.I), "CWE-79"),
    (re.compile(r"(path[-_.]?traversal|zip[-_.]?slip|\bCWE-22\b)", re.I), "CWE-22"),
    (re.compile(r"(\bssrf\b|server[-_.]?side[-_.]?request|\bCWE-918\b)", re.I), "CWE-918"),
    (re.compile(r"(eval|exec|code[-_.]?injection|deserializ|pickle|\bB301\b|\bB307\b|\bCWE-94\b|\bCWE-502\b)", re.I), "CWE-94"),
    (re.compile(r"(weak[-_.]?hash|md5|sha1|\bB303\b|\bB324\b|\bCWE-327\b|\bCWE-328\b)", re.I), "CWE-327"),
    (re.compile(r"(aws[-_.]?access|trufflehog\.aws|AKIA|\bAWS\b)", re.I), "SECRET-AWS-ACCESS-KEY"),
    (re.compile(r"(github[-_.]?(pat|token)|trufflehog\.github|ghp_|gho_)", re.I), "SECRET-GITHUB-TOKEN"),
    (re.compile(r"(slack[-_.]?token|trufflehog\.slack|xox[baprs])", re.I), "SECRET-SLACK-TOKEN"),
    (re.compile(r"(private[-_.]?key|trufflehog\.privatekey|pem|rsa[-_.]?key)", re.I), "SECRET-PRIVATE-KEY"),
    (re.compile(r"(generic[-_.]?secret|hardcoded[-_.]?(password|secret)|password|\bB105\b|\bB106\b|\bCWE-798\b)", re.I), "CWE-798"),
    (re.compile(r"(rate[-_.]?limit|missing[-_.]?limiter|\bCWE-770\b)", re.I), "CWE-770"),
    (re.compile(r"(dto|sensitive[-_.]?field|excessive[-_.]?data|\bCWE-200\b|\bCWE-359\b)", re.I), "CWE-200"),
    (re.compile(r"(dockerfile.*root|run[-_.]?as[-_.]?root|CKV_DOCKER_2|CKV_DOCKER_3|non[-_.]?root)", re.I), "IAC-CONTAINER-ROOT-USER"),
    (re.compile(r"(public[-_.]?s3|s3[-_.]?public|CKV_AWS_19|CKV_AWS_20|CKV_AWS_21)", re.I), "IAC-PUBLIC-STORAGE"),
    (re.compile(r"(security[-_.]?group.*0\.0\.0\.0|open[-_.]?ingress|CKV_AWS_24|CKV_AWS_25)", re.I), "IAC-OPEN-INGRESS"),
    (re.compile(r"(cors|wildcard[-_.]?origin|CWE-942)", re.I), "CWE-942"),
    (re.compile(r"(tls|ssl|cert|CWE-295|CWE-326)", re.I), "CWE-295"),
)


def canonicalize_rule_id(rule_id: str, cwe_ids: list[str] | None = None, category: str = "") -> str:
    """Map a tool-specific rule identifier to a stable canonical rule/weakness ID."""
    combined = f"{rule_id} {' '.join(cwe_ids or [])} {category}".strip()
    for pattern, canonical in _CANONICAL_RULE_RULES:
        if pattern.search(combined):
            return canonical
    if cwe_ids:
        for cwe in cwe_ids:
            clean = str(cwe).strip().upper()
            if clean.startswith("CWE-"):
                return clean
    clean_rule = re.sub(r"[^a-zA-Z0-9._:-]+", "-", rule_id.strip().lower()).strip("-")
    if clean_rule.startswith(("cve-", "ghsa-")):
        return clean_rule.upper()
    return clean_rule or "unknown-rule"


def normalize_file_path(path: str | None) -> str | None:
    """Normalize filesystem paths by stripping worktree prefixes and leading slashes."""
    if not path:
        return None
    cleaned = str(path).replace("\\", "/").strip()
    if "worktrees/" in cleaned:
        cleaned = cleaned.split("worktrees/")[-1]
        cleaned = cleaned.split("/", 1)[-1] if "/" in cleaned else cleaned
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    # Collapse redundant slashes
    cleaned = re.sub(r"/+", "/", cleaned)
    return cleaned or None


def normalize_endpoint(endpoint: str | None) -> str | None:
    """Normalize HTTP URL or route path for stable cross-tool correlation."""
    if not endpoint:
        return None
    raw = str(endpoint).strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower()
        port = f":{parsed.port}" if parsed.port else ""
        path = re.sub(r"/+", "/", parsed.path or "/").rstrip("/") or "/"
        return f"{parsed.scheme.lower()}://{host}{port}{path}"
    path = re.sub(r"/+", "/", raw).rstrip("/") or "/"
    return path if path.startswith("/") else f"/{path}"


def normalize_location(loc: FindingLocation) -> str:
    """Return canonical string key for a FindingLocation."""
    if loc.endpoint:
        ep = normalize_endpoint(loc.endpoint) or ""
        method = (loc.method or "ANY").upper()
        return f"endpoint:{method}:{ep}"
    fpath = normalize_file_path(loc.file_path) or ""
    start = loc.start_line if loc.start_line is not None else 0
    end = loc.end_line if loc.end_line is not None else start
    return f"file:{fpath}:{start}:{end}"


def compute_finding_fingerprint(
    canonical_rule_id: str,
    asset_id: str,
    location: FindingLocation,
) -> str:
    """Compute SHA-256 fingerprint over canonical rule + asset + normalized location."""
    norm_loc = normalize_location(location)
    raw = f"{canonical_rule_id.strip().lower()}|{asset_id.strip().lower()}|{norm_loc}"
    return sha256_hex(raw)


def _coerce_severity(val: Any, default: Severity = Severity.MEDIUM) -> Severity:
    if isinstance(val, Severity):
        return val
    if val is None:
        return default
    return _SEVERITY_ALIASES.get(str(val).strip().upper(), default)


def _coerce_confidence(val: Any, default: Confidence = Confidence.MEDIUM) -> Confidence:
    if isinstance(val, Confidence):
        return val
    if val is None:
        return default
    return _CONFIDENCE_ALIASES.get(str(val).strip().upper(), default)


class NormalizedAdapterResult(BaseModel):
    """Normalized outcome of running and parsing one adapter."""

    model_config = ConfigDict(extra="forbid")

    adapter: str
    engine_id: str
    engine_version: str
    evidence_state: EvidenceState
    observations: list[CanonicalObservation] = Field(default_factory=list)
    findings: list[CanonicalFinding] = Field(default_factory=list)
    provenance: FindingProvenance
    errors: list[str] = Field(default_factory=list)
    applicable_checks: int = 1
    assessed_checks: int = 1
    metadata: dict[str, Any] = Field(default_factory=dict)


class BaseEvidenceNormalizer(ABC):
    """Contract for normalizing raw scanner output into CanonicalFindings."""

    adapter_name: str = "base"
    default_tier: EvidenceTier = EvidenceTier.E1_SOURCE_CODE
    valid_exit_codes: frozenset[int] = frozenset({0, 1})

    @abstractmethod
    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        """Extract raw finding dictionaries from validated adapter payload."""

    def _parse_raw_payload(self, raw_output: Any) -> tuple[Any, str | None]:
        """Parse string/bytes JSON/JSONL or pass through dict/list/ScannerExecutionResult."""
        if raw_output is None:
            return None, "Missing raw output payload"
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", errors="replace")
        if isinstance(raw_output, str):
            stripped = raw_output.strip()
            if not stripped:
                return None, "Empty output payload"
            try:
                return json.loads(stripped), None
            except json.JSONDecodeError:
                # Support JSONL (e.g. TruffleHog)
                lines = [line.strip() for line in stripped.splitlines() if line.strip()]
                if len(lines) > 1:
                    items = []
                    for line in lines:
                        try:
                            items.append(json.loads(line))
                        except json.JSONDecodeError as exc:
                            return None, f"Malformed JSONL output: {exc}"
                    return items, None
                return None, "Malformed JSON output"
        return raw_output, None

    def normalize(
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
        engine_version: str | None = None,
        error_message: str | None = None,
        engine_available: bool = True,
        applicable: bool = True,
        fallback: bool = False,
    ) -> NormalizedAdapterResult:
        """Normalize raw adapter output with strict error & unavailability semantics."""
        version = (engine_version or "unknown").strip() or "unknown"
        status_upper = (status or "").strip().upper()

        # Duck-type ScannerExecutionResult if passed directly
        if hasattr(raw_output, "raw_findings") and hasattr(raw_output, "scanner"):
            scanner_val = (
                raw_output.scanner.value
                if hasattr(raw_output.scanner, "value")
                else str(raw_output.scanner)
            )
            version = getattr(raw_output, "version", version) or version
            status_upper = str(getattr(raw_output, "status", status_upper)).upper()
            exit_code = getattr(raw_output, "exit_code", exit_code)
            error_message = getattr(raw_output, "error_message", error_message) or getattr(
                raw_output, "error_code", None
            )
            fallback = bool(getattr(raw_output, "fallback", fallback))
            engine_id = getattr(raw_output, "source_tool", None) or scanner_val
        else:
            engine_id = self.adapter_name

        # Compute digest of scrubbed input (never hashing unredacted raw output into persisted metadata)
        scrubbed_input = redact_payload(raw_output) if not hasattr(raw_output, "raw_findings") else str(type(raw_output))
        input_digest = sha256_hex(
            json.dumps(scrubbed_input, sort_keys=True, default=str)
        )
        provenance = FindingProvenance(
            engine_id=engine_id,
            tool_version=version,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            digest=input_digest,
            validation_method=f"{self.adapter_name}_adapter_normalizer",
            fallback=fallback,
        )

        # 1. Applicability check
        if not applicable or status_upper == "NOT_APPLICABLE":
            return NormalizedAdapterResult(
                adapter=self.adapter_name,
                engine_id=engine_id,
                engine_version=version,
                evidence_state=EvidenceState.NOT_APPLICABLE,
                provenance=provenance,
                applicable_checks=0,
                assessed_checks=0,
            )

        # 2. Missing / unavailable engine MUST yield Not Verified, NEVER Pass
        if not engine_available or status_upper in _UNAVAILABLE_STATUSES:
            msg = redact_evidence_text(
                error_message or f"Adapter '{self.adapter_name}' unavailable or unverified."
            )
            return NormalizedAdapterResult(
                adapter=self.adapter_name,
                engine_id=engine_id,
                engine_version=version,
                evidence_state=EvidenceState.NOT_VERIFIED,
                provenance=provenance,
                errors=[msg],
                applicable_checks=1,
                assessed_checks=0,
            )

        # 3. Tool error / crash / timeout / invalid exit code MUST yield Error, NEVER Pass
        if (
            status_upper in _ERROR_STATUSES
            or (exit_code is not None and exit_code not in self.valid_exit_codes)
            or (error_message and status_upper not in ("", "COMPLETED", "PASS", "OK"))
        ):
            msg = redact_evidence_text(
                error_message or f"Adapter '{self.adapter_name}' failed (status={status_upper or 'ERROR'}, exit_code={exit_code})."
            )
            return NormalizedAdapterResult(
                adapter=self.adapter_name,
                engine_id=engine_id,
                engine_version=version,
                evidence_state=EvidenceState.ERROR,
                provenance=provenance,
                errors=[msg],
                applicable_checks=1,
                assessed_checks=0,
            )

        # 4. Parse payload (malformed output -> Error, NEVER Pass)
        if hasattr(raw_output, "raw_findings"):
            records = self._extract_from_scanner_execution_result(raw_output)
        else:
            parsed, parse_error = self._parse_raw_payload(raw_output)
            if parse_error is not None:
                return NormalizedAdapterResult(
                    adapter=self.adapter_name,
                    engine_id=engine_id,
                    engine_version=version,
                    evidence_state=EvidenceState.ERROR,
                    provenance=provenance,
                    errors=[redact_evidence_text(parse_error)],
                    applicable_checks=1,
                    assessed_checks=0,
                )
            try:
                records = self._extract_records(parsed)
            except (ValueError, TypeError, KeyError) as exc:
                return NormalizedAdapterResult(
                    adapter=self.adapter_name,
                    engine_id=engine_id,
                    engine_version=version,
                    evidence_state=EvidenceState.ERROR,
                    provenance=provenance,
                    errors=[redact_evidence_text(f"Malformed {self.adapter_name} schema: {exc}")],
                    applicable_checks=1,
                    assessed_checks=0,
                )

        # 5. Build CanonicalObservations and CanonicalFindings with parser-boundary redaction
        observations: list[CanonicalObservation] = []
        findings: list[CanonicalFinding] = []
        states_seen: list[EvidenceState] = []

        for rec in records:
            clean_rec = redact_payload(rec)
            rule_id = str(clean_rec.get("rule_id") or f"{self.adapter_name}-rule")
            category = str(clean_rec.get("category") or "misconfig")
            cwes = [str(c) for c in (clean_rec.get("cwe_ids") or []) if c]
            owasps = [str(o) for o in (clean_rec.get("owasp_refs") or []) if o]
            controls = sorted(set(cwes + owasps + [str(c) for c in (clean_rec.get("compliance_controls") or []) if c]))

            file_path = normalize_file_path(clean_rec.get("file_path"))
            endpoint = normalize_endpoint(clean_rec.get("endpoint"))
            if not file_path and not endpoint:
                file_path = "<unknown>"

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
            rec_state = clean_rec.get("evidence_state") or EvidenceState.FAIL
            if not isinstance(rec_state, EvidenceState):
                rec_state = EvidenceState(rec_state)
            states_seen.append(rec_state)

            ev_id = str(uuid4())
            ev_payload = {
                "evidence_id": ev_id,
                "adapter": self.adapter_name,
                "rule_id": rule_id,
                "location": location.model_dump(),
                "snippet": snippet,
                "metadata": clean_rec.get("metadata") or {},
            }
            ev_digest = sha256_hex(json.dumps(ev_payload, sort_keys=True, default=str))
            ev_ref = EvidenceReference(
                evidence_id=ev_id,
                storage_uri=f"evidence://{organization_id}/{project_id}/{ev_id}",
                artifact_digest_sha256=ev_digest,
                tier=clean_rec.get("tier") or self.default_tier,
                redacted_excerpt=snippet,
            )

            rec_engine = str(clean_rec.get("engine_id") or engine_id)
            rec_version = str(clean_rec.get("engine_version") or version)
            rec_prov = provenance.model_copy(
                update={
                    "engine_id": rec_engine,
                    "tool_version": rec_version,
                    "digest": ev_digest,
                }
            )
            severity = _coerce_severity(clean_rec.get("severity"))
            confidence = _coerce_confidence(clean_rec.get("confidence"))

            obs = CanonicalObservation(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                engine_id=rec_engine,
                engine_version=rec_version,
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
                raw_metadata=clean_rec.get("metadata") or {},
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
                    engine_id=rec_engine,
                    engine_version=rec_version,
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

        # Determine aggregate adapter evidence_state
        if not records:
            overall_state = EvidenceState.NOT_VERIFIED if fallback else EvidenceState.PASS
        elif EvidenceState.ERROR in states_seen:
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
            adapter=self.adapter_name,
            engine_id=engine_id,
            engine_version=version,
            evidence_state=overall_state,
            observations=observations,
            findings=findings,
            provenance=provenance,
            applicable_checks=max(1, len(records)),
            assessed_checks=0 if overall_state in (EvidenceState.ERROR, EvidenceState.NOT_VERIFIED) else max(1, len(records)),
        )

    def _extract_from_scanner_execution_result(self, result: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for rf in result.raw_findings:
            out.append(
                {
                    "rule_id": rf.rule_id,
                    "title": rf.title,
                    "description": rf.description,
                    "category": rf.category,
                    "severity": rf.severity.value if hasattr(rf.severity, "value") else str(rf.severity),
                    "confidence": rf.confidence.value if hasattr(rf.confidence, "value") else str(rf.confidence),
                    "file_path": rf.file_path,
                    "start_line": rf.start_line,
                    "end_line": rf.end_line,
                    "snippet": rf.raw_snippet,
                    "cwe_ids": list(rf.cwe_ids or []),
                    "owasp_refs": list(rf.owasp_refs or []),
                    "engine_id": rf.source_tool,
                    "engine_version": rf.source_version,
                    "metadata": dict(rf.raw_metadata or {}),
                }
            )
        return out


class SemgrepNormalizer(BaseEvidenceNormalizer):
    adapter_name = "semgrep"
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict) or "results" not in payload or not isinstance(payload["results"], list):
            raise ValueError("Expected Semgrep JSON object with 'results' list")
        if payload.get("errors"):
            # Semgrep fatal errors reported inside JSON
            fatal = [e for e in payload["errors"] if isinstance(e, dict) and e.get("level") == "error"]
            if fatal and not payload["results"]:
                raise ValueError(f"Semgrep reported execution errors: {fatal[0].get('message', 'unknown')}")
        records: list[dict[str, Any]] = []
        for item in payload["results"]:
            if not isinstance(item, dict):
                raise ValueError("Semgrep result item must be an object")
            extra = item.get("extra") or {}
            meta = extra.get("metadata") or {}
            start = item.get("start") or {}
            end = item.get("end") or {}
            cwes = meta.get("cwe") or []
            if isinstance(cwes, str):
                cwes = [cwes]
            owasp = meta.get("owasp") or []
            if isinstance(owasp, str):
                owasp = [owasp]
            records.append(
                {
                    "rule_id": item.get("check_id") or "semgrep-rule",
                    "title": extra.get("message") or item.get("check_id") or "Semgrep finding",
                    "description": extra.get("message") or "",
                    "category": meta.get("category") or "injection",
                    "severity": extra.get("severity") or "MEDIUM",
                    "confidence": meta.get("confidence") or "HIGH",
                    "file_path": item.get("path"),
                    "start_line": start.get("line", 0),
                    "end_line": end.get("line", start.get("line", 0)),
                    "snippet": extra.get("lines") or "",
                    "cwe_ids": cwes,
                    "owasp_refs": owasp,
                    "metadata": {"semgrep_metadata": meta},
                }
            )
        return records


class BanditNormalizer(BaseEvidenceNormalizer):
    adapter_name = "bandit"
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict) or "results" not in payload or not isinstance(payload["results"], list):
            raise ValueError("Expected Bandit JSON object with 'results' list")
        records: list[dict[str, Any]] = []
        for item in payload["results"]:
            if not isinstance(item, dict):
                raise ValueError("Bandit result item must be an object")
            issue_cwe = item.get("issue_cwe") or {}
            cwes = [f"CWE-{issue_cwe['id']}"] if isinstance(issue_cwe, dict) and issue_cwe.get("id") else []
            line_range = item.get("line_range") or []
            start_line = item.get("line_number") or (line_range[0] if line_range else 0)
            end_line = line_range[-1] if line_range else start_line
            records.append(
                {
                    "rule_id": item.get("test_id") or item.get("test_name") or "bandit-rule",
                    "title": item.get("test_name") or item.get("issue_text") or "Bandit finding",
                    "description": item.get("issue_text") or "",
                    "category": "misconfig" if str(item.get("test_id", "")).startswith("B1") else "injection",
                    "severity": item.get("issue_severity") or "MEDIUM",
                    "confidence": item.get("issue_confidence") or "MEDIUM",
                    "file_path": item.get("filename"),
                    "start_line": start_line,
                    "end_line": end_line,
                    "snippet": item.get("code") or "",
                    "cwe_ids": cwes,
                    "metadata": {"more_info": item.get("more_info")},
                }
            )
        return records


class GitleaksNormalizer(BaseEvidenceNormalizer):
    adapter_name = "gitleaks"
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, list):
            raise ValueError("Expected Gitleaks JSON array")
        records: list[dict[str, Any]] = []
        for item in payload:
            if not isinstance(item, dict):
                raise ValueError("Gitleaks entry must be an object")
            line_text = item.get("Match") or item.get("Secret") or ""
            records.append(
                {
                    "rule_id": item.get("RuleID") or "gitleaks-secret",
                    "title": item.get("Description") or f"Hardcoded secret ({item.get('RuleID', 'secret')})",
                    "description": f"Secret detected by Gitleaks rule {item.get('RuleID', 'unknown')}",
                    "category": "secrets",
                    "severity": "CRITICAL",
                    "confidence": "HIGH",
                    "file_path": item.get("File"),
                    "start_line": item.get("StartLine", 0),
                    "end_line": item.get("EndLine", item.get("StartLine", 0)),
                    "snippet": line_text,
                    "cwe_ids": ["CWE-798"],
                    "metadata": {"commit": item.get("Commit"), "fingerprint": item.get("Fingerprint")},
                }
            )
        return records


class TruffleHogNormalizer(BaseEvidenceNormalizer):
    adapter_name = "trufflehog"
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if isinstance(payload, dict) and "results" in payload:
            items = payload["results"]
        elif isinstance(payload, list):
            items = payload
        else:
            raise ValueError("Expected TruffleHog JSON/JSONL array or results list")
        if not isinstance(items, list):
            raise ValueError("TruffleHog items must be a list")
        records: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("TruffleHog entry must be an object")
            meta = item.get("SourceMetadata") or {}
            data = meta.get("Data") or {}
            fs = data.get("Filesystem") or data.get("Git") or {}
            detector = item.get("DetectorName") or "generic-secret"
            verified = bool(item.get("Verified", False))
            records.append(
                {
                    "rule_id": f"trufflehog.{detector.lower()}",
                    "title": f"Exposed {detector} credential",
                    "description": f"TruffleHog detected {detector} secret (verified={verified})",
                    "category": "secrets",
                    "severity": "CRITICAL",
                    "confidence": "CONFIRMED" if verified else "HIGH",
                    "file_path": fs.get("file") or item.get("file") or "<git-history>",
                    "start_line": fs.get("line", item.get("line", 0)),
                    "end_line": fs.get("line", item.get("line", 0)),
                    "snippet": item.get("Raw") or item.get("Redacted") or "",
                    "cwe_ids": ["CWE-798"],
                    "metadata": {"verified": verified, "commit": fs.get("commit")},
                }
            )
        return records


class OsvNormalizer(BaseEvidenceNormalizer):
    adapter_name = "osv"
    default_tier = EvidenceTier.E2_CONFIG_MANIFEST
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict) or "results" not in payload or not isinstance(payload["results"], list):
            raise ValueError("Expected OSV JSON object with 'results' list")
        records: list[dict[str, Any]] = []
        for res_item in payload["results"]:
            if not isinstance(res_item, dict):
                raise ValueError("OSV result item must be an object")
            source_path = ((res_item.get("source") or {}).get("path")) or "lockfile"
            for pkg_entry in res_item.get("packages") or []:
                pkg = pkg_entry.get("package") or {}
                pkg_name = pkg.get("name") or "unknown-package"
                pkg_ver = pkg.get("version") or "unknown"
                for vuln in pkg_entry.get("vulnerabilities") or []:
                    vuln_id = vuln.get("id") or "OSV-UNKNOWN"
                    cwes = (vuln.get("database_specific") or {}).get("cwe_ids") or []
                    sev = "HIGH"
                    for s in vuln.get("severity") or []:
                        if isinstance(s, dict) and s.get("score"):
                            sev = "HIGH"
                    records.append(
                        {
                            "rule_id": vuln_id,
                            "title": f"{vuln_id} in {pkg_name}@{pkg_ver}",
                            "description": vuln.get("summary") or vuln.get("details") or f"Vulnerable dependency {pkg_name}",
                            "category": "dependency",
                            "severity": sev,
                            "confidence": "HIGH",
                            "file_path": source_path,
                            "start_line": 1,
                            "end_line": 1,
                            "snippet": f"{pkg_name}=={pkg_ver}",
                            "cwe_ids": cwes,
                            "metadata": {"ecosystem": pkg.get("ecosystem"), "aliases": vuln.get("aliases", [])},
                        }
                    )
        return records


class CheckovNormalizer(BaseEvidenceNormalizer):
    adapter_name = "checkov"
    default_tier = EvidenceTier.E2_CONFIG_MANIFEST
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        # Checkov emits either a single dict or a list of dicts per check type
        blocks = payload if isinstance(payload, list) else [payload] if isinstance(payload, dict) else None
        if blocks is None:
            raise ValueError("Expected Checkov JSON object or array")
        records: list[dict[str, Any]] = []
        for block in blocks:
            if not isinstance(block, dict) or "results" not in block:
                raise ValueError("Expected Checkov block with 'results'")
            results = block.get("results") or {}
            for check in results.get("failed_checks") or []:
                if not isinstance(check, dict):
                    raise ValueError("Checkov failed_check must be an object")
                lines = check.get("file_line_range") or [1, 1]
                start_line = lines[0] if len(lines) >= 1 else 1
                end_line = lines[1] if len(lines) >= 2 else start_line
                records.append(
                    {
                        "rule_id": check.get("check_id") or "CKV_UNKNOWN",
                        "title": check.get("check_name") or check.get("check_id") or "IaC misconfiguration",
                        "description": check.get("guideline") or check.get("check_name") or "",
                        "category": "iac",
                        "severity": check.get("severity") or "MEDIUM",
                        "confidence": "HIGH",
                        "file_path": check.get("file_path") or check.get("repo_file_path"),
                        "start_line": start_line,
                        "end_line": end_line,
                        "snippet": str(check.get("code_block") or check.get("resource") or ""),
                        "metadata": {"resource": check.get("resource"), "check_type": block.get("check_type")},
                    }
                )
        return records


class CustomNormalizer(BaseEvidenceNormalizer):
    adapter_name = "custom"
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        items = payload.get("findings") if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            raise ValueError("Expected Custom findings list or dict with 'findings'")
        records: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Custom finding item must be an object")
            state_val = item.get("evidence_state")
            if state_val is None and "rate-limit" in str(item.get("rule_id", "")).lower():
                state_val = EvidenceState.POTENTIAL_GAP
            records.append(
                {
                    "rule_id": item.get("rule_id") or "custom-rule",
                    "title": item.get("title") or item.get("rule_id") or "Custom finding",
                    "description": item.get("description") or "",
                    "category": item.get("category") or "misconfig",
                    "severity": item.get("severity") or "MEDIUM",
                    "confidence": item.get("confidence") or "MEDIUM",
                    "file_path": item.get("file_path"),
                    "endpoint": item.get("endpoint"),
                    "method": item.get("method"),
                    "start_line": item.get("start_line"),
                    "end_line": item.get("end_line"),
                    "snippet": item.get("snippet") or item.get("raw_snippet") or "",
                    "cwe_ids": item.get("cwe_ids") or [],
                    "owasp_refs": item.get("owasp_refs") or [],
                    "evidence_state": state_val or EvidenceState.FAIL,
                    "metadata": item.get("metadata") or {},
                }
            )
        return records


class DastNormalizer(BaseEvidenceNormalizer):
    adapter_name = "dast"
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    valid_exit_codes = frozenset({0, 1})

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if hasattr(payload, "findings") and hasattr(payload, "target_url"):
            items = list(payload.findings)
            passes = list(getattr(payload, "evidenced_passes", []))
        elif isinstance(payload, dict):
            if payload.get("target_verified") is False or payload.get("consent_recorded") is False:
                return [
                    {
                        "rule_id": "dast.ownership_unverified",
                        "title": "DAST target ownership or consent not verified",
                        "description": "Active runtime testing refused without verified ownership and recorded consent.",
                        "category": "dast",
                        "severity": "INFO",
                        "confidence": "CONFIRMED",
                        "endpoint": payload.get("target_url") or "/unverified",
                        "evidence_state": EvidenceState.NOT_VERIFIED,
                    }
                ]
            if "findings" not in payload or not isinstance(payload["findings"], list):
                raise ValueError("Expected DAST payload with 'findings' list")
            items = payload["findings"]
            passes = payload.get("evidenced_passes") or []
        else:
            raise ValueError("Expected DAST dict or DastExecutionResult")

        records: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("DAST finding must be an object")
            records.append(
                {
                    "rule_id": item.get("rule_id") or "dast-check",
                    "title": item.get("title") or "DAST runtime finding",
                    "description": item.get("description") or "",
                    "category": item.get("category") or "dast",
                    "severity": item.get("severity") or "MEDIUM",
                    "confidence": item.get("confidence") or "HIGH",
                    "endpoint": item.get("endpoint") or item.get("affected") or item.get("url") or "/",
                    "method": item.get("method") or "GET",
                    "file_path": item.get("file_path"),
                    "snippet": item.get("request_evidence") or item.get("response_evidence") or item.get("snippet") or "",
                    "cwe_ids": item.get("cwe_ids") or [],
                    "owasp_refs": item.get("owasp_refs") or [],
                    "evidence_state": item.get("evidence_state") or EvidenceState.FAIL,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": item.get("metadata") or {},
                }
            )
        for p in passes:
            if isinstance(p, dict):
                records.append(
                    {
                        "rule_id": p.get("rule_id") or "dast-pass",
                        "title": p.get("title") or "DAST evidenced pass",
                        "description": p.get("description") or "",
                        "category": "dast",
                        "severity": "INFO",
                        "confidence": "HIGH",
                        "endpoint": p.get("endpoint") or "/",
                        "evidence_state": EvidenceState.PASS,
                        "tier": EvidenceTier.E5_RUNTIME_TEST,
                    }
                )
        return records


class DpdpNormalizer(BaseEvidenceNormalizer):
    adapter_name = "dpdp"
    default_tier = EvidenceTier.E3_SUPPLIED_DOCS
    valid_exit_codes = frozenset({0})

    _STATE_MAP: dict[str, EvidenceState] = {
        "PASS": EvidenceState.PASS,
        "PASS_EVIDENCED": EvidenceState.PASS,
        "FAIL": EvidenceState.FAIL,
        "FAIL_EVIDENCED": EvidenceState.FAIL,
        "POTENTIAL_GAP": EvidenceState.POTENTIAL_GAP,
        "POTENTIAL GAP": EvidenceState.POTENTIAL_GAP,
        "NOT_VERIFIED": EvidenceState.NOT_VERIFIED,
        "NOT VERIFIED": EvidenceState.NOT_VERIFIED,
        "NOT_APPLICABLE": EvidenceState.NOT_APPLICABLE,
        "NOT APPLICABLE": EvidenceState.NOT_APPLICABLE,
        "ERROR": EvidenceState.ERROR,
        "UPCOMING": EvidenceState.UPCOMING,
    }

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict) or "controls" not in payload or not isinstance(payload["controls"], list):
            raise ValueError("Expected DPDP JSON object with 'controls' list")
        records: list[dict[str, Any]] = []
        for ctrl in payload["controls"]:
            if not isinstance(ctrl, dict):
                raise ValueError("DPDP control entry must be an object")
            raw_state = str(ctrl.get("state") or "NOT_VERIFIED").strip().upper()
            eff_status = str(ctrl.get("effective_date_status") or "").strip().upper()
            if eff_status == "UPCOMING" and raw_state in ("NOT_VERIFIED", "UPCOMING", ""):
                mapped_state = EvidenceState.UPCOMING
            else:
                mapped_state = self._STATE_MAP.get(raw_state, EvidenceState.NOT_VERIFIED)
            records.append(
                {
                    "rule_id": ctrl.get("control_id") or "DPDP-UNKNOWN",
                    "title": ctrl.get("title") or ctrl.get("control_id") or "DPDP Control",
                    "description": ctrl.get("rationale") or "",
                    "category": "dpdp",
                    "severity": ctrl.get("severity") or ("HIGH" if mapped_state == EvidenceState.FAIL else "MEDIUM"),
                    "confidence": ctrl.get("confidence") or "MEDIUM",
                    "file_path": ctrl.get("file_path") or "dpdp-policy-assessment",
                    "start_line": ctrl.get("line_number") or 1,
                    "end_line": ctrl.get("line_number") or 1,
                    "snippet": ctrl.get("evidence_excerpt") or ctrl.get("rationale") or "",
                    "compliance_controls": [ctrl.get("control_id") or "DPDP", ctrl.get("act_section") or "DPDP-2023"],
                    "evidence_state": mapped_state,
                    "tier": EvidenceTier.E3_SUPPLIED_DOCS,
                    "metadata": {
                        "effective_date_status": eff_status or None,
                        "act_section": ctrl.get("act_section"),
                        "legal_caveat": "Automated assessment supports readiness, not legal advice or certification.",
                    },
                }
            )
        return records


ADAPTER_NORMALIZERS: dict[str, BaseEvidenceNormalizer] = {
    "semgrep": SemgrepNormalizer(),
    "bandit": BanditNormalizer(),
    "gitleaks": GitleaksNormalizer(),
    "trufflehog": TruffleHogNormalizer(),
    "osv": OsvNormalizer(),
    "osv-scanner": OsvNormalizer(),
    "checkov": CheckovNormalizer(),
    "custom": CustomNormalizer(),
    "dast": DastNormalizer(),
    "dpdp": DpdpNormalizer(),
}


def normalize_adapter_output(
    adapter: str,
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
    engine_version: str | None = None,
    error_message: str | None = None,
    engine_available: bool = True,
    applicable: bool = True,
    fallback: bool = False,
) -> NormalizedAdapterResult:
    """Normalize raw scanner output using the registered adapter normalizer."""
    key = adapter.strip().lower()
    normalizer = ADAPTER_NORMALIZERS.get(key)
    if normalizer is None:
        digest = sha256_hex(f"unknown-adapter:{key}")
        return NormalizedAdapterResult(
            adapter=key,
            engine_id=key or "unknown",
            engine_version=engine_version or "unknown",
            evidence_state=EvidenceState.NOT_VERIFIED,
            provenance=FindingProvenance(
                engine_id=key or "unknown",
                tool_version=engine_version or "unknown",
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                digest=digest,
                validation_method="unregistered_adapter",
                fallback=True,
            ),
            errors=[f"Unsupported adapter '{adapter}'; marked Not Verified."],
            applicable_checks=1,
            assessed_checks=0,
        )
    return normalizer.normalize(
        raw_output,
        organization_id=organization_id,
        project_id=project_id,
        scan_id=scan_id,
        asset_id=asset_id,
        repo_revision=repo_revision,
        environment=environment,
        scope=scope,
        exit_code=exit_code,
        status=status,
        engine_version=engine_version,
        error_message=error_message,
        engine_available=engine_available,
        applicable=applicable,
        fallback=fallback,
    )
