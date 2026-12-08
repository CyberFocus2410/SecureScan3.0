"""E09 — API Contract & Fuzz Testing adapters (Schemathesis / Newman compatible) (WO-09).

Enforces:
- Verified target ownership (`target_verified=True`)
- Recorded active-testing consent (`consent_recorded=True`)
- Anti-SSRF URL validation (`verify_network_target_prerequisites`)
- EngineRegistry E09 capability gate for live execution
- Honest WO-04 normalization: crash/timeout/malformed -> Error, unverified/missing -> Not Verified
- Parser-boundary secret redaction (`[REDACTED:<type>]`) on all requests, errors, and responses
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse
from uuid import uuid4

import httpx
import jsonschema
import yaml

from app.core.domain_enums import EvidenceTier
from app.core.safe_fetch import resolve_and_pin_destination
from app.core.tools import find_cli_tool
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text, redact_payload
from app.execution.engine_registry import EngineRegistry
from app.scanners.api_db.base import (
    ApiDbExecutionResult,
    BaseApiDbAdapter,
    verify_network_target_prerequisites,
)

ClientCallable = Callable[..., Any]

_STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|sqlalchemy\.exc\.|psycopg2\.|sqlite3\.OperationalError|at .+\.py:\d+)",
    re.IGNORECASE,
)

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


@dataclass(frozen=True)
class ApiResponseSnapshot:
    """Normalized HTTP response returned by client_fn or bounded httpx probe."""

    status_code: int
    headers: dict[str, str]
    text: str
    json_body: Any = None
    elapsed_ms: int = 0


def _coerce_response_snapshot(resp: Any) -> ApiResponseSnapshot:
    """Convert TestClient / httpx.Response / dict / ApiResponseSnapshot into ApiResponseSnapshot."""
    if isinstance(resp, ApiResponseSnapshot):
        return resp
    if isinstance(resp, dict):
        if "status_code" not in resp:
            raise ValueError("Response dict missing 'status_code'.")
        text = str(resp.get("text") or "")
        json_body = resp.get("json_body")
        if json_body is None and "json" in resp:
            json_body = resp.get("json")
        if not text and json_body is not None:
            text = json.dumps(json_body)
        headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
        return ApiResponseSnapshot(
            status_code=int(resp["status_code"]),
            headers=headers,
            text=text,
            json_body=json_body,
            elapsed_ms=int(resp.get("elapsed_ms") or 0),
        )
    if hasattr(resp, "status_code"):
        headers = {str(k).lower(): str(v) for k, v in getattr(resp, "headers", {}).items()}
        text = getattr(resp, "text", "") or ""
        json_body = None
        if hasattr(resp, "json") and callable(resp.json):
            try:
                json_body = resp.json()
            except Exception:
                json_body = None
        return ApiResponseSnapshot(
            status_code=int(resp.status_code),
            headers=headers,
            text=text,
            json_body=json_body,
        )
    raise ValueError(f"Unsupported response object from client_fn: {type(resp).__name__}")


def _default_ssrf_safe_http_client(
    base_url: str,
    *,
    allow_loopback_fixture: bool = False,
    timeout_seconds: float = 5.0,
) -> ClientCallable:
    """Create a bounded, SSRF-safe httpx caller that revalidates every target URL."""

    def _call(
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> ApiResponseSnapshot:
        full_url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
        _, pinned_url, _ = resolve_and_pin_destination(
            full_url,
            allow_localhost_loopback=allow_loopback_fixture,
        )
        req_headers = dict(headers or {})
        req_headers.setdefault("Host", urlparse(full_url).netloc)
        req_headers.setdefault("User-Agent", "SecureScan-API-Assurance/3.0")
        with httpx.Client(timeout=timeout_seconds, follow_redirects=False, trust_env=False) as client:
            resp = client.request(
                method.upper(),
                str(pinned_url),
                params=params,
                json=json_body,
                headers=req_headers,
            )
            return _coerce_response_snapshot(resp)

    return _call


def _resolve_schema(schema: Any, root_spec: dict[str, Any], _seen: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Resolve local JSON pointer $ref in OpenAPI spec with cycle protection."""
    if not isinstance(schema, dict):
        return {}
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/") and ref not in _seen:
        parts = ref[2:].split("/")
        cur: Any = root_spec
        for part in parts:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if isinstance(cur, dict):
            return _resolve_schema(cur, root_spec, _seen | {ref})
    return schema


def _synthesize_valid_value(schema: dict[str, Any], root_spec: dict[str, Any], _depth: int = 0) -> Any:
    """Generate a minimal valid value matching a JSON Schema / OpenAPI schema."""
    if _depth > 5:
        return "sample"
    resolved = _resolve_schema(schema, root_spec)
    if "example" in resolved:
        return resolved["example"]
    if "default" in resolved:
        return resolved["default"]
    if isinstance(resolved.get("enum"), list) and resolved["enum"]:
        return resolved["enum"][0]

    schema_type = resolved.get("type")
    if schema_type == "integer":
        return max(1, int(resolved.get("minimum", 1)))
    if schema_type == "number":
        return float(resolved.get("minimum", 1.0))
    if schema_type == "boolean":
        return True
    if schema_type == "array":
        item_schema = resolved.get("items") or {"type": "string"}
        return [_synthesize_valid_value(item_schema, root_spec, _depth + 1)]
    if schema_type == "object" or "properties" in resolved:
        props = resolved.get("properties") or {}
        out: dict[str, Any] = {}
        for key, prop_schema in props.items():
            if isinstance(prop_schema, dict):
                out[str(key)] = _synthesize_valid_value(prop_schema, root_spec, _depth + 1)
        return out

    fmt = str(resolved.get("format") or "").lower()
    if fmt == "email":
        return "qa-probe@example.com"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    return "sample-value"


class SchemathesisAdapter(BaseApiDbAdapter):
    """E09 OpenAPI contract and negative/fuzz testing adapter (Schemathesis-compatible)."""

    engine_id = "E09"
    tool_name = "schemathesis"
    version = "3.38.5"
    timeout_seconds = 120
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e09_openapi_contract_fuzz"

    @staticmethod
    def verify_prerequisites(
        *,
        base_url: str,
        target_verified: bool,
        consent_recorded: bool,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        """Enforce ownership, consent, and anti-SSRF before API contract/fuzz probing."""
        return verify_network_target_prerequisites(
            action_label="E09 API contract/fuzz scan",
            target_url=base_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )

    @staticmethod
    def parse_openapi_spec(spec_source: dict[str, Any] | str | Path) -> dict[str, Any]:
        """Load and validate an OpenAPI 3.x / Swagger 2.0 specification."""
        parsed: Any
        if isinstance(spec_source, Path):
            raw = spec_source.read_text(encoding="utf-8")
            parsed = yaml.safe_load(raw)
        elif isinstance(spec_source, str):
            stripped = spec_source.strip()
            if not stripped:
                raise ValueError("OpenAPI specification string is empty.")
            parsed = yaml.safe_load(stripped)
        elif isinstance(spec_source, dict):
            parsed = spec_source
        else:
            raise ValueError("Unsupported OpenAPI specification input type.")

        if not isinstance(parsed, dict):
            raise ValueError("OpenAPI specification must deserialize to a mapping.")
        if "paths" not in parsed or not isinstance(parsed["paths"], dict):
            raise ValueError("OpenAPI specification missing required 'paths' object.")
        if "openapi" not in parsed and "swagger" not in parsed:
            raise ValueError("Specification missing 'openapi' or 'swagger' version header.")
        return parsed

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        """Extract normalized findings from Schemathesis JSON reports or internal records."""
        if not isinstance(payload, dict):
            raise ValueError("Expected Schemathesis JSON object.")
        if payload.get("target_verified") is False or payload.get("consent_recorded") is False:
            return [
                {
                    "rule_id": "api-contract.prerequisites_unverified",
                    "title": "API contract/fuzz scan refused: target ownership or consent unverified",
                    "description": "E09 active API testing requires verified target ownership and recorded consent.",
                    "category": "api_assurance",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": payload.get("base_url") or "/",
                    "evidence_state": EvidenceState.NOT_VERIFIED,
                }
            ]

        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])

        raw_items = payload.get("failures")
        if raw_items is None:
            raw_items = payload.get("results")
        if raw_items is None and isinstance(payload.get("checks"), list):
            raw_items = payload["checks"]
        if not isinstance(raw_items, list):
            raise ValueError("Expected Schemathesis report with 'results', 'failures', or 'checks' list.")

        records: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_items):
            if not isinstance(item, dict):
                raise ValueError(f"Schemathesis entry at index {idx} must be an object.")
            passed = item.get("passed")
            if passed is None:
                status_val = str(item.get("status") or "").lower()
                passed = status_val in ("pass", "passed", "success", "ok")
            endpoint = item.get("path") or item.get("endpoint") or "/"
            method = str(item.get("method") or "GET").upper()
            check_name = str(item.get("check") or item.get("rule_id") or "contract_conformance")
            snippet = item.get("evidence") or item.get("snippet") or item.get("message") or ""
            records.append(
                {
                    "rule_id": item.get("rule_id") or f"schemathesis.{check_name}",
                    "title": item.get("title") or f"API Contract Check ({check_name}) on {method} {endpoint}",
                    "description": item.get("message") or item.get("description") or f"Check '{check_name}' on {method} {endpoint}",
                    "category": "api_assurance",
                    "severity": item.get("severity") or ("INFO" if passed else "HIGH"),
                    "confidence": item.get("confidence") or "HIGH",
                    "endpoint": endpoint,
                    "method": method,
                    "snippet": snippet,
                    "cwe_ids": item.get("cwe_ids") or ([] if passed else ["CWE-20"]),
                    "owasp_refs": item.get("owasp_refs") or ["API8:2023-Security Misconfiguration"],
                    "evidence_state": EvidenceState.PASS if passed else EvidenceState.FAIL,
                    "metadata": {"check": check_name, "status_code": item.get("status_code")},
                }
            )
        return records

    def _run_contract_and_fuzz_checks(
        self,
        *,
        spec: dict[str, Any],
        base_url: str,
        client_fn: ClientCallable,
        max_operations: int = 50,
    ) -> ApiDbExecutionResult:
        exec_ref = f"e09-schemathesis-{uuid4().hex[:12]}"
        records: list[dict[str, Any]] = []
        ops_checked = 0

        for path_template, path_item in spec["paths"].items():
            if not isinstance(path_item, dict):
                continue
            path_level_params = path_item.get("parameters") or []
            for method_key, op in path_item.items():
                if method_key.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                    continue
                if ops_checked >= max_operations:
                    break
                ops_checked += 1
                method = method_key.upper()
                params_spec = [*path_level_params, *(op.get("parameters") or [])]

                resolved_path = path_template
                query_params: dict[str, Any] = {}
                headers: dict[str, str] = {}
                typed_params_for_fuzz: list[tuple[str, str, dict[str, Any]]] = []

                for p in params_spec:
                    if not isinstance(p, dict):
                        continue
                    p_name = str(p.get("name") or "")
                    p_in = str(p.get("in") or "query")
                    p_schema = _resolve_schema(p.get("schema") or {"type": "string"}, spec)
                    if not p_name:
                        continue
                    val = _synthesize_valid_value(p_schema, spec)
                    if p_in == "path":
                        resolved_path = resolved_path.replace(f"{{{p_name}}}", str(val))
                    elif p_in == "query":
                        query_params[p_name] = val
                    elif p_in == "header":
                        headers[p_name] = str(val)
                    typed_params_for_fuzz.append((p_in, p_name, p_schema))

                req_body_spec = op.get("requestBody") or {}
                req_json_schema: dict[str, Any] | None = None
                req_body_required = bool(req_body_spec.get("required", False))
                valid_json_body: Any = None
                if isinstance(req_body_spec, dict):
                    app_json = (req_body_spec.get("content") or {}).get("application/json") or {}
                    if isinstance(app_json, dict) and isinstance(app_json.get("schema"), dict):
                        req_json_schema = _resolve_schema(app_json["schema"], spec)
                        valid_json_body = _synthesize_valid_value(req_json_schema, spec)

                # 1. Happy-path contract conformance call
                try:
                    snap = _coerce_response_snapshot(
                        client_fn(
                            method,
                            resolved_path,
                            params=query_params or None,
                            json_body=valid_json_body,
                            headers=headers or None,
                        )
                    )
                except TimeoutError as exc:
                    return ApiDbExecutionResult(
                        engine_id=self.engine_id,
                        tool_name=self.tool_name,
                        version=self.version,
                        status="TIMEOUT",
                        exit_code=124,
                        error_code="TIMEOUT",
                        error_message=redact_evidence_text(f"API contract check timed out: {exc}"),
                        execution_ref=exec_ref,
                    )
                except Exception as exc:
                    return ApiDbExecutionResult(
                        engine_id=self.engine_id,
                        tool_name=self.tool_name,
                        version=self.version,
                        status="FAILED",
                        exit_code=2,
                        error_code="CRASH",
                        error_message=redact_evidence_text(f"API contract check crashed: {exc}"),
                        execution_ref=exec_ref,
                    )

                responses_spec = op.get("responses") or {}
                declared_codes = {str(k) for k in responses_spec.keys()}
                status_str = str(snap.status_code)
                op_failed = False

                if snap.status_code >= 500:
                    op_failed = True
                    records.append(
                        {
                            "rule_id": "api-contract-server-error",
                            "title": f"Server 5xx Error on Contract Request ({method} {path_template})",
                            "description": f"Valid contract request to {method} {resolved_path} returned HTTP {snap.status_code}.",
                            "category": "api_assurance",
                            "severity": "HIGH",
                            "confidence": "CONFIRMED",
                            "endpoint": resolved_path,
                            "method": method,
                            "snippet": redact_evidence_text(snap.text[:400]),
                            "cwe_ids": ["CWE-755"],
                            "owasp_refs": ["API8:2023-Security Misconfiguration"],
                            "evidence_state": EvidenceState.FAIL,
                            "metadata": {"status_code": snap.status_code, "base_url": base_url},
                        }
                    )
                elif declared_codes and status_str not in declared_codes and "default" not in declared_codes:
                    op_failed = True
                    records.append(
                        {
                            "rule_id": "api-contract-undocumented-status",
                            "title": f"Undocumented HTTP Status {snap.status_code} ({method} {path_template})",
                            "description": f"Endpoint returned HTTP {snap.status_code}, which is not declared in OpenAPI responses {sorted(declared_codes)}.",
                            "category": "api_assurance",
                            "severity": "MEDIUM",
                            "confidence": "CONFIRMED",
                            "endpoint": resolved_path,
                            "method": method,
                            "snippet": f"HTTP {snap.status_code} not in {sorted(declared_codes)}",
                            "cwe_ids": ["CWE-1059"],
                            "owasp_refs": ["API9:2023-Improper Inventory Management"],
                            "evidence_state": EvidenceState.FAIL,
                            "metadata": {"status_code": snap.status_code},
                        }
                    )

                # Validate JSON response schema if declared
                resp_def = responses_spec.get(status_str) or responses_spec.get("default") or {}
                resp_json_spec = ((resp_def.get("content") or {}).get("application/json") or {}) if isinstance(resp_def, dict) else {}
                resp_schema = resp_json_spec.get("schema") if isinstance(resp_json_spec, dict) else None
                if isinstance(resp_schema, dict):
                    resolved_resp_schema = _resolve_schema(resp_schema, spec)
                    if snap.json_body is None:
                        op_failed = True
                        records.append(
                            {
                                "rule_id": "api-contract-schema-mismatch",
                                "title": f"Non-JSON Response Body for JSON Schema ({method} {path_template})",
                                "description": f"OpenAPI specifies JSON response schema for {status_str}, but response body was not valid JSON.",
                                "category": "api_assurance",
                                "severity": "MEDIUM",
                                "confidence": "CONFIRMED",
                                "endpoint": resolved_path,
                                "method": method,
                                "snippet": redact_evidence_text(snap.text[:300]),
                                "cwe_ids": ["CWE-20"],
                                "owasp_refs": ["API8:2023-Security Misconfiguration"],
                                "evidence_state": EvidenceState.FAIL,
                            }
                        )
                    else:
                        try:
                            full_schema = dict(resolved_resp_schema)
                            if "components" in spec:
                                full_schema.setdefault("components", spec["components"])
                            jsonschema.validate(instance=snap.json_body, schema=full_schema)
                        except jsonschema.ValidationError as val_err:
                            op_failed = True
                            records.append(
                                {
                                    "rule_id": "api-contract-schema-mismatch",
                                    "title": f"Response Schema Conformance Violation ({method} {path_template})",
                                    "description": f"Response violated OpenAPI schema: {val_err.message}",
                                    "category": "api_assurance",
                                    "severity": "MEDIUM",
                                    "confidence": "CONFIRMED",
                                    "endpoint": resolved_path,
                                    "method": method,
                                    "snippet": redact_evidence_text(val_err.message[:300]),
                                    "cwe_ids": ["CWE-20"],
                                    "owasp_refs": ["API3:2023-Broken Object Property Level Authorization"],
                                    "evidence_state": EvidenceState.FAIL,
                                }
                            )

                # Check response secret / stack-trace leakage
                if snap.text and (redact_evidence_text(snap.text) != snap.text or _STACK_TRACE_RE.search(snap.text)):
                    op_failed = True
                    records.append(
                        {
                            "rule_id": "api-contract-sensitive-data-leakage",
                            "title": f"Sensitive Credential or Stack Trace Leak ({method} {path_template})",
                            "description": "API response exposed sensitive credential material or internal stack trace.",
                            "category": "data_exposure",
                            "severity": "HIGH",
                            "confidence": "CONFIRMED",
                            "endpoint": resolved_path,
                            "method": method,
                            "snippet": redact_evidence_text(snap.text[:300]),
                            "cwe_ids": ["CWE-200", "CWE-209"],
                            "owasp_refs": ["API3:2023-Broken Object Property Level Authorization"],
                            "evidence_state": EvidenceState.FAIL,
                        }
                    )

                if not op_failed:
                    records.append(
                        {
                            "rule_id": "pass-api-contract-conformance",
                            "title": f"API Contract Verified ({method} {path_template})",
                            "description": f"Contract check passed for {method} {resolved_path} (HTTP {snap.status_code}).",
                            "category": "api_assurance",
                            "severity": "INFO",
                            "confidence": "CONFIRMED",
                            "endpoint": resolved_path,
                            "method": method,
                            "snippet": f"HTTP {snap.status_code}",
                            "evidence_state": EvidenceState.PASS,
                        }
                    )

                # 2. Bounded Negative / Fuzz Checks
                fuzz_cases: list[tuple[str, str, dict[str, Any], Any]] = []
                for p_in, p_name, p_schema in typed_params_for_fuzz:
                    if p_schema.get("type") in ("integer", "number"):
                        fuzzed_path = resolved_path
                        fuzzed_query = dict(query_params)
                        if p_in == "path":
                            fuzzed_path = path_template.replace(f"{{{p_name}}}", "__fuzz_non_numeric__")
                        elif p_in == "query":
                            fuzzed_query[p_name] = "__fuzz_non_numeric__"
                        fuzz_cases.append(("type_confusion", fuzzed_path, fuzzed_query, valid_json_body))
                        break

                if req_json_schema is not None and (req_body_required or req_json_schema.get("required")):
                    fuzz_cases.append(("empty_required_body", resolved_path, query_params, {}))

                for fuzz_name, f_path, f_query, f_body in fuzz_cases:
                    try:
                        f_snap = _coerce_response_snapshot(
                            client_fn(
                                method,
                                f_path,
                                params=f_query or None,
                                json_body=f_body,
                                headers=headers or None,
                            )
                        )
                    except TimeoutError as exc:
                        return ApiDbExecutionResult(
                            engine_id=self.engine_id,
                            tool_name=self.tool_name,
                            version=self.version,
                            status="TIMEOUT",
                            exit_code=124,
                            error_code="TIMEOUT",
                            error_message=redact_evidence_text(f"API fuzz probe timed out: {exc}"),
                            execution_ref=exec_ref,
                        )
                    except Exception as exc:
                        return ApiDbExecutionResult(
                            engine_id=self.engine_id,
                            tool_name=self.tool_name,
                            version=self.version,
                            status="FAILED",
                            exit_code=2,
                            error_code="CRASH",
                            error_message=redact_evidence_text(f"API fuzz probe crashed: {exc}"),
                            execution_ref=exec_ref,
                        )

                    if f_snap.status_code >= 500:
                        records.append(
                            {
                                "rule_id": "api-fuzz-unhandled-server-error",
                                "title": f"Negative Fuzz Triggered 5xx ({fuzz_name}) on {method} {path_template}",
                                "description": f"Negative input ({fuzz_name}) produced unhandled HTTP {f_snap.status_code}.",
                                "category": "api_assurance",
                                "severity": "HIGH",
                                "confidence": "CONFIRMED",
                                "endpoint": f_path,
                                "method": method,
                                "snippet": redact_evidence_text(f_snap.text[:300]),
                                "cwe_ids": ["CWE-20", "CWE-755"],
                                "owasp_refs": ["API8:2023-Security Misconfiguration"],
                                "evidence_state": EvidenceState.FAIL,
                                "metadata": {"fuzz_case": fuzz_name, "status_code": f_snap.status_code},
                            }
                        )
                    elif 200 <= f_snap.status_code < 300:
                        records.append(
                            {
                                "rule_id": "api-fuzz-accepted-invalid-payload",
                                "title": f"Endpoint Accepted Invalid Fuzz Input ({fuzz_name}) on {method} {path_template}",
                                "description": f"Negative test ({fuzz_name}) returned HTTP {f_snap.status_code} instead of rejecting invalid input (400/422).",
                                "category": "api_assurance",
                                "severity": "MEDIUM",
                                "confidence": "HIGH",
                                "endpoint": f_path,
                                "method": method,
                                "snippet": f"fuzz={fuzz_name} -> HTTP {f_snap.status_code}",
                                "cwe_ids": ["CWE-20"],
                                "owasp_refs": ["API3:2023-Broken Object Property Level Authorization"],
                                "evidence_state": EvidenceState.FAIL,
                                "metadata": {"fuzz_case": fuzz_name, "status_code": f_snap.status_code},
                            }
                        )
                    else:
                        records.append(
                            {
                                "rule_id": "pass-api-negative-fuzz-rejected",
                                "title": f"Negative Fuzz Input Properly Rejected ({method} {path_template})",
                                "description": f"Negative case '{fuzz_name}' cleanly rejected with HTTP {f_snap.status_code}.",
                                "category": "api_assurance",
                                "severity": "INFO",
                                "confidence": "CONFIRMED",
                                "endpoint": f_path,
                                "method": method,
                                "snippet": f"fuzz={fuzz_name} -> HTTP {f_snap.status_code}",
                                "evidence_state": EvidenceState.PASS,
                            }
                        )

        return ApiDbExecutionResult(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            status="COMPLETED",
            exit_code=0,
            execution_ref=exec_ref,
            records=records,
            metadata={"operations_checked": ops_checked, "base_url": base_url},
        )

    def execute_canonical(
        self,
        *,
        base_url: str,
        target_verified: bool,
        consent_recorded: bool,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        openapi_spec: dict[str, Any] | str | Path | None = None,
        raw_report: Any = None,
        client_fn: ClientCallable | None = None,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        max_operations: int = 50,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Execute E09 API contract & fuzz checks behind ownership, consent, SSRF, and EngineRegistry gates."""
        ok_pre, refusal_msg = self.verify_prerequisites(
            base_url=base_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )
        if not ok_pre:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=refusal_msg or "API contract scan prerequisites not satisfied.",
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
                )

        if raw_report is not None:
            return self.normalize_canonical(
                raw_report,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
            )

        if openapi_spec is None:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Missing OpenAPI specification or Schemathesis report.",
            )

        try:
            parsed_spec = self.parse_openapi_spec(openapi_spec)
        except Exception as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Malformed OpenAPI specification: {exc}",
            )

        if client_fn is None:
            if not allow_fixture_mode and find_cli_tool("schemathesis") is None:
                return self.not_verified_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason="Schemathesis CLI binary unavailable and no client_fn supplied.",
                )
            caller = _default_ssrf_safe_http_client(
                base_url,
                allow_loopback_fixture=allow_loopback_fixture,
                timeout_seconds=min(float(self.timeout_seconds), 10.0),
            )
        else:
            caller = client_fn

        exec_res = self._run_contract_and_fuzz_checks(
            spec=parsed_spec,
            base_url=base_url,
            client_fn=caller,
            max_operations=max_operations,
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


class NewmanAdapter(BaseApiDbAdapter):
    """E09 Postman / Newman collection assurance adapter."""

    engine_id = "E09"
    tool_name = "newman"
    version = "6.2.1"
    timeout_seconds = 120
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e09_newman_collection"

    @staticmethod
    def verify_prerequisites(
        *,
        base_url: str,
        target_verified: bool,
        consent_recorded: bool,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        return verify_network_target_prerequisites(
            action_label="E09 Newman collection scan",
            target_url=base_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        """Parse Newman JSON reporter output into normalized contract records."""
        if not isinstance(payload, dict):
            raise ValueError("Expected Newman JSON report object.")
        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])

        run_obj = payload.get("run")
        if not isinstance(run_obj, dict):
            raise ValueError("Expected Newman JSON report with 'run' object.")
        executions = run_obj.get("executions")
        if not isinstance(executions, list):
            raise ValueError("Expected Newman 'run.executions' list.")

        failures_by_name: dict[str, list[str]] = {}
        for fail in run_obj.get("failures") or []:
            if not isinstance(fail, dict):
                raise ValueError("Newman failure entry must be an object.")
            src = fail.get("source") or {}
            src_name = str(src.get("name") or fail.get("at") or "unknown")
            err = fail.get("error") or {}
            msg = str(err.get("message") or err.get("test") or "Assertion failed")
            failures_by_name.setdefault(src_name, []).append(msg)

        records: list[dict[str, Any]] = []
        for idx, ex in enumerate(executions):
            if not isinstance(ex, dict):
                raise ValueError(f"Newman execution at index {idx} must be an object.")
            item_obj = ex.get("item") or {}
            name = str(item_obj.get("name") or f"request-{idx}")
            req_obj = ex.get("request") or {}
            resp_obj = ex.get("response") or {}
            method = str(req_obj.get("method") or "GET").upper()
            url_obj = req_obj.get("url")
            endpoint = "/"
            if isinstance(url_obj, dict):
                raw_path = url_obj.get("path")
                if isinstance(raw_path, list):
                    endpoint = "/" + "/".join(str(p) for p in raw_path)
                elif isinstance(url_obj.get("raw"), str):
                    endpoint = urlparse(url_obj["raw"]).path or "/"
            elif isinstance(url_obj, str):
                endpoint = urlparse(url_obj).path or "/"

            code = resp_obj.get("code")
            req_error = ex.get("requestError")
            if req_error:
                records.append(
                    {
                        "rule_id": "newman-request-error",
                        "title": f"Newman Request Execution Error ({name})",
                        "description": redact_evidence_text(str(req_error)),
                        "category": "api_assurance",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                        "endpoint": endpoint,
                        "method": method,
                        "snippet": redact_evidence_text(str(req_error)),
                        "evidence_state": EvidenceState.ERROR,
                    }
                )
                continue

            fail_msgs = failures_by_name.get(name, [])
            if fail_msgs or (isinstance(code, int) and code >= 500):
                records.append(
                    {
                        "rule_id": "newman-contract-assertion-failed",
                        "title": f"Postman/Newman Assertion Failed ({name})",
                        "description": redact_evidence_text("; ".join(fail_msgs) or f"HTTP {code} returned"),
                        "category": "api_assurance",
                        "severity": "HIGH" if (isinstance(code, int) and code >= 500) else "MEDIUM",
                        "confidence": "CONFIRMED",
                        "endpoint": endpoint,
                        "method": method,
                        "snippet": redact_evidence_text("; ".join(fail_msgs) or f"HTTP {code}"),
                        "cwe_ids": ["CWE-20"],
                        "owasp_refs": ["API8:2023-Security Misconfiguration"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )
            else:
                records.append(
                    {
                        "rule_id": "pass-newman-contract",
                        "title": f"Postman/Newman Check Passed ({name})",
                        "description": f"Collection request '{name}' succeeded with HTTP {code}.",
                        "category": "api_assurance",
                        "severity": "INFO",
                        "confidence": "CONFIRMED",
                        "endpoint": endpoint,
                        "method": method,
                        "snippet": f"HTTP {code}",
                        "evidence_state": EvidenceState.PASS,
                    }
                )
        return records

    @staticmethod
    def _flatten_collection_items(items: list[Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            if "item" in entry and isinstance(entry["item"], list):
                out.extend(NewmanAdapter._flatten_collection_items(entry["item"]))
            elif "request" in entry:
                out.append(entry)
        return out

    def execute_canonical(
        self,
        *,
        base_url: str,
        target_verified: bool,
        consent_recorded: bool,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        collection: dict[str, Any] | str | Path | None = None,
        raw_report: Any = None,
        client_fn: ClientCallable | None = None,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        max_requests: int = 50,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Execute Postman collection checks or normalize a Newman report behind safety gates."""
        ok_pre, refusal_msg = self.verify_prerequisites(
            base_url=base_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )
        if not ok_pre:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=refusal_msg or "Newman prerequisites not satisfied.",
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
                )

        if raw_report is not None:
            return self.normalize_canonical(
                raw_report,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
            )

        if collection is None:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Missing Postman collection or Newman report.",
            )

        try:
            if isinstance(collection, Path):
                parsed_col = json.loads(collection.read_text(encoding="utf-8"))
            elif isinstance(collection, str):
                parsed_col = json.loads(collection)
            elif isinstance(collection, dict):
                parsed_col = collection
            else:
                raise ValueError("Unsupported Postman collection type.")
            if not isinstance(parsed_col, dict) or not isinstance(parsed_col.get("item"), list):
                raise ValueError("Postman collection missing 'item' array.")
        except Exception as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Malformed Postman collection: {exc}",
            )

        caller = client_fn or _default_ssrf_safe_http_client(
            base_url,
            allow_loopback_fixture=allow_loopback_fixture,
            timeout_seconds=min(float(self.timeout_seconds), 10.0),
        )
        items = self._flatten_collection_items(parsed_col["item"])[:max_requests]
        records: list[dict[str, Any]] = []
        exec_ref = f"e09-newman-{uuid4().hex[:12]}"

        for idx, item in enumerate(items):
            name = str(item.get("name") or f"request-{idx}")
            req = item.get("request") or {}
            method = str(req.get("method") or "GET").upper()
            url_val = req.get("url")
            if isinstance(url_val, dict):
                path = "/" + "/".join(str(p) for p in (url_val.get("path") or []))
            elif isinstance(url_val, str):
                path = urlparse(url_val).path or url_val
            else:
                path = "/"
            headers = {
                str(h.get("key")): str(h.get("value") or "")
                for h in (req.get("header") or [])
                if isinstance(h, dict) and h.get("key")
            }
            body_raw = (req.get("body") or {}).get("raw") if isinstance(req.get("body"), dict) else None
            json_body = None
            if isinstance(body_raw, str) and body_raw.strip():
                try:
                    json_body = json.loads(body_raw)
                except json.JSONDecodeError:
                    json_body = None

            try:
                snap = _coerce_response_snapshot(
                    caller(method, path, json_body=json_body, headers=headers or None)
                )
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
                    reason=f"Newman request '{name}' timed out: {exc}",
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
                    reason=f"Newman request '{name}' crashed: {exc}",
                    execution_ref=exec_ref,
                )

            expected_status = item.get("expected_status")
            failed = snap.status_code >= 500 or (
                expected_status is not None and snap.status_code != int(expected_status)
            )
            if failed:
                records.append(
                    {
                        "rule_id": "newman-collection-check-failed",
                        "title": f"Postman Collection Check Failed ({name})",
                        "description": f"Request {method} {path} returned HTTP {snap.status_code} (expected {expected_status or '< 500'}).",
                        "category": "api_assurance",
                        "severity": "HIGH" if snap.status_code >= 500 else "MEDIUM",
                        "confidence": "CONFIRMED",
                        "endpoint": path,
                        "method": method,
                        "snippet": redact_evidence_text(snap.text[:300] or f"HTTP {snap.status_code}"),
                        "cwe_ids": ["CWE-755" if snap.status_code >= 500 else "CWE-20"],
                        "owasp_refs": ["API8:2023-Security Misconfiguration"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )
            else:
                records.append(
                    {
                        "rule_id": "pass-newman-collection-check",
                        "title": f"Postman Collection Check Passed ({name})",
                        "description": f"Request {method} {path} returned expected HTTP {snap.status_code}.",
                        "category": "api_assurance",
                        "severity": "INFO",
                        "confidence": "CONFIRMED",
                        "endpoint": path,
                        "method": method,
                        "snippet": f"HTTP {snap.status_code}",
                        "evidence_state": EvidenceState.PASS,
                    }
                )

        exec_res = ApiDbExecutionResult(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            status="COMPLETED",
            exit_code=0,
            execution_ref=exec_ref,
            records=records,
            metadata={"requests_checked": len(items), "base_url": base_url},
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


ApiContractFuzzAdapter = SchemathesisAdapter
