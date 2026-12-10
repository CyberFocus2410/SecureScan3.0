"""Wave 2 live-website DAST, API schema, CSP/CORS, TLS, DNS/DMARC, and CT log scanner adapters."""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from app.core.safe_fetch import assert_safe_target_url
from app.evidence.schemas import redact_evidence_text
from app.scanners.base import RawFinding, ScannerExecutionResult
from app.scanners.extended_tools import (
    _CliScannerBase,
    _SEVERITY_MAP,
    _extract_json_blob,
)
from app.schemas.enums import Confidence, ScannerName, Severity


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _safe_http_probe(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> tuple[int, dict[str, str], str]:
    """Execute a single non-redirecting SSRF-checked HTTP GET probe."""
    assert_safe_target_url(url)
    req_headers = {"User-Agent": "SecureScan-DefensiveAuditor/3.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirectHandler, urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(resp.status)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(32768).decode("utf-8", errors="ignore")
            return status, resp_headers, body
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        body = ""
        try:
            body = exc.read(16384).decode("utf-8", errors="ignore")
        except Exception:
            pass
        return int(exc.code), resp_headers, body


def _require_target_url(context: dict[str, Any]) -> str:
    url = str(context.get("target_url") or "").strip()
    if url:
        assert_safe_target_url(url)
    return url


# ============================================================================
# IN-PROCESS SSRF-GUARDED LIVE HTTP / DNS / CT VERIFIERS (#72, #73, #75, #82)
# ============================================================================


class _LiveHttpBase(_CliScannerBase):
    """Base for passive SSRF-guarded live HTTP/DNS verifiers."""

    mode = "dast"
    binary_name = "builtin-http"

    def probe(self, target_url: str, context: dict[str, Any]) -> list[RawFinding]:
        raise NotImplementedError

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        start = time.time()
        if self.requires_verified_target and context.get("target_verified") is not True:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_APPLICABLE",
                duration_ms=int((time.time() - start) * 1000),
                error_code="TARGET_NOT_VERIFIED",
                error_message="Verified target ownership required before active testing.",
                source_tool=self.tool_name,
                fallback=False,
            )
        target_url = str(context.get("target_url") or "").strip()
        if not target_url:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version="unknown",
                status="NOT_APPLICABLE",
                duration_ms=0,
                error_code="MISSING_TARGET_URL",
                source_tool=self.tool_name,
                fallback=False,
            )
        assert_safe_target_url(target_url)
        try:
            findings = self.probe(target_url, context)
            for f in findings:
                f.source_tool = self.tool_name
                f.source_version = self.VERSION
                f.raw_snippet = redact_evidence_text(f.raw_snippet)
                f.description = redact_evidence_text(f.description)
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="COMPLETED",
                duration_ms=int((time.time() - start) * 1000),
                raw_findings=findings,
                source_tool=self.tool_name,
                fallback=False,
            )
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=int((time.time() - start) * 1000),
                error_code=type(exc).__name__,
                error_message=redact_evidence_text(str(exc)),
                source_tool=self.tool_name,
                fallback=False,
            )


class CspEvaluatorAdapter(_LiveHttpBase):
    """#72 Google CSP Evaluator rule engine over live HTTP response headers."""

    VERSION = "1.0.0"
    tool_name = "csp-evaluator"
    display_name = "Google CSP Evaluator"
    tier = "QUICK"
    category = "dast"

    @staticmethod
    def evaluate_csp_header(csp: str | None, target_url: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        if not csp or not csp.strip():
            findings.append(RawFinding(
                rule_id="csp-evaluator.missing-csp",
                title="Missing `Content-Security-Policy` Header",
                description=f"`{target_url}` returned no enforcing `Content-Security-Policy` response header.",
                category="dast",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet="Content-Security-Policy: <absent>",
                cwe_ids=["CWE-693", "CWE-79"],
                owasp_refs=["A02:2025"],
                technical_fix="Configure a strict nonce- or hash-based `Content-Security-Policy` with `object-src 'none'; base-uri 'self'; frame-ancestors 'none'`.",
                validation_steps="Confirm `Content-Security-Policy` header is returned on HTML responses.",
            ))
            return findings

        directives: dict[str, list[str]] = {}
        for part in csp.split(";"):
            tokens = part.strip().split()
            if tokens:
                directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]

        script_sources = directives.get("script-src") or directives.get("default-src") or []
        if "'unsafe-inline'" in script_sources and not any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script_sources):
            findings.append(RawFinding(
                rule_id="csp-evaluator.script-unsafe-inline",
                title="CSP Allows `'unsafe-inline'` Script Execution Without Nonce/Hash",
                description=f"`Content-Security-Policy` on `{target_url}` permits `'unsafe-inline'` in `script-src`/`default-src`, neutralizing XSS mitigation.",
                category="dast",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=csp[:280],
                cwe_ids=["CWE-79"],
                owasp_refs=["A02:2025"],
                technical_fix="Replace `'unsafe-inline'` with per-request cryptographic `'nonce-<random>'` + `'strict-dynamic'`.",
                validation_steps="Verify `script-src` has no unnonced `'unsafe-inline'`.",
            ))
        if "'unsafe-eval'" in script_sources:
            findings.append(RawFinding(
                rule_id="csp-evaluator.script-unsafe-eval",
                title="CSP Permits `'unsafe-eval'` Dynamic Code Execution",
                description=f"CSP on `{target_url}` allows `'unsafe-eval'`, enabling `eval()`/`Function()` DOM XSS sinks.",
                category="dast",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=csp[:280],
                cwe_ids=["CWE-95"],
                owasp_refs=["A02:2025"],
                technical_fix="Remove `'unsafe-eval'` from `script-src`.",
                validation_steps="Inspect `Content-Security-Policy` header.",
            ))
        if "*" in script_sources or "data:" in script_sources or "http:" in script_sources:
            findings.append(RawFinding(
                rule_id="csp-evaluator.wildcard-script-src",
                title="CSP Allows Wildcard / `data:` / `http:` Script Origins",
                description=f"CSP on `{target_url}` allows arbitrary script host loading (`*`, `data:`, or `http:`).",
                category="dast",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=csp[:280],
                cwe_ids=["CWE-79"],
                owasp_refs=["A02:2025"],
                technical_fix="Restrict `script-src` to `'self'` or `'strict-dynamic'` with cryptographic nonces.",
                validation_steps="Re-test with CSP Evaluator.",
            ))
        if "object-src" not in directives and "'none'" not in (directives.get("default-src") or []):
            findings.append(RawFinding(
                rule_id="csp-evaluator.missing-object-src",
                title="CSP Missing `object-src 'none'` Directive",
                description=f"CSP on `{target_url}` omits `object-src 'none'`.",
                category="dast",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=csp[:240],
                owasp_refs=["A02:2025"],
                technical_fix="Add `object-src 'none'; base-uri 'self'` to `Content-Security-Policy`.",
                validation_steps="Verify `object-src 'none'` is present.",
            ))
        return findings

    def probe(self, target_url: str, context: dict[str, Any]) -> list[RawFinding]:
        _, headers, _ = _safe_http_probe(target_url)
        return self.evaluate_csp_header(headers.get("content-security-policy"), target_url)


class CorsyOriginProbeAdapter(_LiveHttpBase):
    """#73 CORSy Safe Origin Reflection & Null-Origin Misconfiguration Probe."""

    VERSION = "1.0.0"
    tool_name = "corsy"
    display_name = "CORSy Safe Origin Probe"
    tier = "QUICK"
    category = "dast"

    @staticmethod
    def evaluate_cors_response(sent_origin: str, acao: str | None, acac: str | None, target_url: str) -> list[RawFinding]:
        if not acao:
            return []
        acao_val = acao.strip()
        creds = str(acac or "").strip().lower() == "true"
        findings: list[RawFinding] = []
        if acao_val == sent_origin and sent_origin != "null":
            findings.append(RawFinding(
                rule_id="corsy.arbitrary-origin-reflection",
                title="CORS Reflects Untrusted Arbitrary `Origin`" + (" With Credentials" if creds else ""),
                description=(
                    f"`{target_url}` reflected `Access-Control-Allow-Origin: {acao_val}` for untrusted origin `{sent_origin}`"
                    + (" with `Access-Control-Allow-Credentials: true`, allowing cross-origin authenticated data theft." if creds else ".")
                ),
                category="dast",
                severity=Severity.CRITICAL if creds else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=f"ACAO: {acao_val} | ACAC: {creds}",
                cwe_ids=["CWE-942"],
                owasp_refs=["A01:2025", "A02:2025"],
                technical_fix="Validate `Origin` against an exact allowlist of trusted origins and never reflect arbitrary origins with credentials.",
                validation_steps=f"Send `Origin: {sent_origin}` and confirm `Access-Control-Allow-Origin` is omitted.",
            ))
        elif acao_val == "null":
            findings.append(RawFinding(
                rule_id="corsy.null-origin-allowed",
                title="CORS Allows Sandboxed `null` Origin",
                description=f"`{target_url}` returned `Access-Control-Allow-Origin: null` (exploitable via sandboxed iframe).",
                category="dast",
                severity=Severity.HIGH if creds else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=f"ACAO: null | ACAC: {creds}",
                cwe_ids=["CWE-942"],
                owasp_refs=["A02:2025"],
                technical_fix="Remove `null` from allowed CORS origins.",
                validation_steps="Send `Origin: null` and confirm no `Access-Control-Allow-Origin: null` header is returned.",
            ))
        return findings

    def probe(self, target_url: str, context: dict[str, Any]) -> list[RawFinding]:
        parsed = urllib.parse.urlparse(target_url)
        host = (parsed.hostname or "example.com").lower()
        findings: list[RawFinding] = []
        for probe_origin in (
            "https://securescan-cors-check.invalid",
            "null",
            f"https://{host}.securescan-cors-check.invalid",
        ):
            _, hdrs, _ = _safe_http_probe(target_url, headers={"Origin": probe_origin})
            hits = self.evaluate_cors_response(
                probe_origin,
                hdrs.get("access-control-allow-origin"),
                hdrs.get("access-control-allow-credentials"),
                target_url,
            )
            findings.extend(hits)
            if hits:
                break
        return findings


class SubdomainTakeoverAdapter(_LiveHttpBase):
    """#75 Subjack / Dangling CNAME Subdomain Takeover Verifier (verified targets only)."""

    VERSION = "1.0.0"
    tool_name = "subjack"
    display_name = "DNS / Subdomain Takeover Checker"
    tier = "STANDARD"
    category = "dast"
    requires_verified_target = True

    _TAKEOVER_SIGNATURES: tuple[tuple[str, str, str], ...] = (
        ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
        ("herokuapp.com", "No such app", "Heroku"),
        ("s3.amazonaws.com", "NoSuchBucket", "AWS S3"),
        ("azurewebsites.net", "404 Web Site not found", "Azure App Service"),
        ("ghost.io", "The thing you were looking for is no longer here", "Ghost"),
        ("myshopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
        ("surge.sh", "project not found", "Surge.sh"),
        ("pantheonsite.io", "404 error unknown site", "Pantheon"),
    )

    def probe(self, target_url: str, context: dict[str, Any]) -> list[RawFinding]:
        host = (urllib.parse.urlparse(target_url).hostname or "").strip().lower()
        if not host:
            return []
        cnames: list[str] = []
        try:
            import dns.resolver  # type: ignore

            answers = dns.resolver.resolve(host, "CNAME", lifetime=5.0)
            cnames = [str(r.target).rstrip(".").lower() for r in answers]
        except Exception:
            try:
                canonical, _, _ = socket.gethostbyname_ex(host)
                if canonical and canonical.lower() != host:
                    cnames = [canonical.lower()]
            except Exception:
                cnames = []

        if not cnames:
            return []

        _, _, body = _safe_http_probe(target_url)
        findings: list[RawFinding] = []
        for cname in cnames:
            for suffix, body_sig, provider in self._TAKEOVER_SIGNATURES:
                if cname.endswith(suffix) and body_sig.lower() in body.lower():
                    findings.append(RawFinding(
                        rule_id=f"subjack.dangling-{provider.lower().replace(' ', '-')}",
                        title=f"Subdomain Takeover: `{host}` Points to Unclaimed {provider} (`{cname}`)",
                        description=f"`{host}` has CNAME `{cname}` returning unclaimed {provider} signature (`{body_sig}`).",
                        category="dast",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        file_path=target_url[:1024],
                        start_line=1,
                        end_line=1,
                        raw_snippet=f"{host} CNAME {cname} ({body_sig})",
                        cwe_ids=["CWE-284"],
                        owasp_refs=["A02:2025"],
                        technical_fix=f"Remove dangling DNS CNAME `{cname}` for `{host}` or reclaim the {provider} resource immediately.",
                        validation_steps=f"Query `dig CNAME {host}` and verify the record is deleted or resolves to an active owned service.",
                    ))
        return findings


class CrtShWatcherAdapter(_LiveHttpBase):
    """#82 Certificate Transparency Log Watcher (crt.sh public CT inventory)."""

    VERSION = "1.0.0"
    tool_name = "crtsh"
    display_name = "Certificate Transparency Watcher"
    tier = "STANDARD"
    category = "tls"

    def probe(self, target_url: str, context: dict[str, Any]) -> list[RawFinding]:
        host = (urllib.parse.urlparse(target_url).hostname or "").strip().lower()
        if not host or host in ("localhost", "127.0.0.1") or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            return []
        q = urllib.parse.quote(host)
        ct_url = f"https://crt.sh/?q={q}&output=json"
        status, _, body = _safe_http_probe(ct_url, timeout=8.0)
        if status != 200 or not body.strip().startswith("["):
            return []
        try:
            records = json.loads(body)
        except json.JSONDecodeError:
            return []
        wildcards = set()
        for r in records[:100]:
            if not isinstance(r, dict):
                continue
            nv = str(r.get("name_value") or "")
            for entry in nv.splitlines():
                if entry.strip().startswith("*."):
                    wildcards.add(entry.strip())
        findings: list[RawFinding] = []
        if wildcards:
            sample = ", ".join(sorted(wildcards)[:5])
            findings.append(RawFinding(
                rule_id="crtsh.wildcard-certificate-exposure",
                title=f"Wildcard TLS Certificate(s) Issued in CT Logs ({sample})",
                description=(
                    f"Certificate Transparency logs record wildcard certificate(s) `{sample}` for `{host}`, "
                    "increasing blast radius if a single subdomain TLS key is compromised."
                ),
                category="tls",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=f"CT wildcard certs: {sample}",
                owasp_refs=["A02:2025"],
                technical_fix="Prefer scoped SAN certificates per service/subdomain and monitor CT logs for unauthorized issuance + CAA DNS records.",
                validation_steps="Verify DNS `CAA` record restricts certificate issuance to authorized CAs.",
            ))
        return findings


# ============================================================================
# SANDBOXED CLI LIVE WEB, API, TLS & DNS SCANNERS (#67, #69, #71, #74, #77-79)
# ============================================================================


class SchemathesisAdapter(_CliScannerBase):
    """#67 Schemathesis OpenAPI property-based API security fuzzer (verified targets only)."""

    VERSION = "3.39.0"
    tool_name = "schemathesis"
    display_name = "Schemathesis OpenAPI Tester"
    binary_name = "schemathesis"
    mode = "dast"
    tier = "DEEP"
    category = "api_security"
    allow_network = True
    requires_verified_target = True
    timeout_seconds = 150
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        target_url = _require_target_url(context)
        if not target_url:
            return False
        if context.get("openapi_url"):
            assert_safe_target_url(str(context["openapi_url"]))
            return True
        base = target_url.rstrip("/")
        for candidate in (f"{base}/openapi.json", f"{base}/swagger.json", f"{base}/api/openapi.json"):
            try:
                code, _, body = _safe_http_probe(candidate, timeout=4.0)
                if code == 200 and ('"openapi"' in body or '"swagger"' in body):
                    context["openapi_url"] = candidate
                    return True
            except Exception:
                continue
        return False

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [
            cli_bin, "run",
            str(context["openapi_url"]),
            "--checks", "not_a_server_error",
            "--max-examples", "5",
            "--request-timeout", "5000",
            "--no-color",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        schema_url = str(context.get("openapi_url") or context.get("target_url") or "")
        for ln in (stdout or "").splitlines():
            s = ln.strip()
            if "500 Internal Server Error" in s or "Server error" in s or "[500]" in s:
                findings.append(RawFinding(
                    rule_id="schemathesis.unhandled-500",
                    title=f"Schemathesis Triggered Unhandled 5xx API Error: {s[:110]}",
                    description=f"Property-based OpenAPI fuzzing against `{schema_url}` triggered a 5xx response: {s}",
                    category="api_security",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=schema_url[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=s[:240],
                    cwe_ids=["CWE-20", "CWE-755"],
                    owasp_refs=["API8:2023", "A05:2025"],
                    technical_fix="Validate request parameters/payloads strictly against OpenAPI schema bounds before business logic.",
                    validation_steps=f"Re-run `schemathesis run --checks not_a_server_error {schema_url}`.",
                ))
        return findings[:25]


class GraphqlCopAdapter(_CliScannerBase):
    """#69 GraphQL-Cop safe read-only GraphQL posture & introspection auditor."""

    VERSION = "1.14"
    tool_name = "graphql-cop"
    display_name = "GraphQL-Cop Auditor"
    binary_name = "graphql-cop"
    mode = "dast"
    tier = "STANDARD"
    category = "api_security"
    allow_network = True
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        target_url = _require_target_url(context)
        if not target_url:
            return False
        base = target_url.rstrip("/")
        gql_url = base if base.endswith("/graphql") else f"{base}/graphql"
        context["graphql_url"] = gql_url
        return True

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, "-t", str(context["graphql_url"]), "-o", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        gql_url = str(context.get("graphql_url") or "")
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for item in items:
            if not isinstance(item, dict) or not item.get("result"):
                continue
            title = str(item.get("title") or "GraphQL misconfiguration")
            desc = str(item.get("description") or title)
            sev = _SEVERITY_MAP.get(str(item.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
            slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") or "issue"
            findings.append(RawFinding(
                rule_id=f"graphql-cop.{slug}",
                title=f"GraphQL: {title}"[:220],
                description=f"`{gql_url}` — {desc} ({item.get('impact', '')})".strip(),
                category="api_security",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=gql_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=title,
                owasp_refs=["API8:2023"],
                technical_fix="Disable production GraphQL introspection, enforce query depth/cost/batching limits, and disable field suggestions.",
                validation_steps=f"Re-run `graphql-cop -t {gql_url}`.",
            ))
        return findings[:25]


class ArjunAdapter(_CliScannerBase):
    """#71 Arjun safe GET parameter discovery on verified targets."""

    VERSION = "2.2.7"
    tool_name = "arjun"
    display_name = "Arjun Parameter Discovery (Safe Mode)"
    binary_name = "arjun"
    mode = "dast"
    tier = "DEEP"
    category = "api_security"
    allow_network = True
    requires_verified_target = True
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_require_target_url(context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        url = str(context["target_url"])
        if in_docker:
            return [
                "sh", "-c",
                f'{cli_bin} -u "$1" -m GET -t 2 -T 5 --passive -oJ /tmp/arjun.json >/dev/null 2>&1 || true; '
                "cat /tmp/arjun.json 2>/dev/null || echo '{}'",
                "sh", url,
            ]
        return [cli_bin, "-u", url, "--passive"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for ep, info in data.items():
            params = info.get("params") if isinstance(info, dict) else (info if isinstance(info, list) else [])
            if not params:
                continue
            plist = ", ".join(str(p) for p in params[:15])
            findings.append(RawFinding(
                rule_id="arjun.undocumented-query-parameters",
                title=f"Undocumented HTTP Parameters Discovered on `{ep}` ({plist})",
                description=f"Arjun identified accepted/passive query parameters `{plist}` on `{ep}`.",
                category="api_security",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                file_path=str(ep)[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=f"Parameters: {plist}",
                owasp_refs=["API9:2023"],
                technical_fix="Audit undocumented query/debug parameters for mass-assignment, SSRF, or auth bypass and reject unknown inputs.",
                validation_steps=f"Verify strict schema `extra='forbid'` validation on `{ep}`.",
            ))
        return findings[:20]


class WebanalyzeAdapter(_CliScannerBase):
    """#74 Webanalyze (Wappalyzer OSS) technology & outdated frontend library fingerprinter."""

    VERSION = "0.4.6"
    tool_name = "webanalyze"
    display_name = "Webanalyze Technology Fingerprinter"
    binary_name = "webanalyze"
    mode = "dast"
    tier = "QUICK"
    category = "dast"
    allow_network = True
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return bool(_require_target_url(context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        apps = "/opt/webanalyze/technologies.json"
        return [cli_bin, "-host", str(context["target_url"]), "-apps", apps, "-output", "json", "-crawl", "0", "-silent"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        target_url = str(context.get("target_url") or "")
        techs: list[str] = []
        for ln in (stdout or "").splitlines():
            s = ln.strip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            for m in obj.get("matches", []) or []:
                app_name = str(m.get("app_name") or "")
                ver = str(m.get("version") or "").strip()
                if not app_name:
                    continue
                label = f"{app_name} {ver}".strip()
                techs.append(label)
                if ver and (
                    (app_name.lower() == "jquery" and ver.startswith(("1.", "2.")))
                    or (app_name.lower() == "php" and ver.startswith(("5.", "7.")))
                    or (app_name.lower() in ("nginx", "apache", "express", "iis"))
                ):
                    findings.append(RawFinding(
                        rule_id=f"webanalyze.exposed-version.{re.sub(r'[^a-z0-9]+', '-', app_name.lower())}",
                        title=f"Exposed / Legacy Technology Version Banner: `{label}`",
                        description=f"`{target_url}` discloses `{label}` in HTTP headers or client assets.",
                        category="dast",
                        severity=Severity.MEDIUM if ver.startswith(("1.", "2.", "5.")) else Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        file_path=target_url[:1024],
                        start_line=1,
                        end_line=1,
                        raw_snippet=label,
                        cwe_ids=["CWE-200"],
                        owasp_refs=["A02:2025"],
                        technical_fix=f"Suppress server version headers (`server_tokens off`) and upgrade legacy client libraries (`{label}`).",
                        validation_steps=f"Re-run `webanalyze -host {target_url}`.",
                    ))
        if not findings and techs:
            sample = ", ".join(dict.fromkeys(techs))[:220]
            findings.append(RawFinding(
                rule_id="webanalyze.stack-fingerprint",
                title=f"Technology Stack Fingerprint ({len(set(techs))} components)",
                description=f"Webanalyze fingerprinted `{target_url}`: {sample}",
                category="dast",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=sample,
                technical_fix="No action required unless unintended version banners are exposed.",
                validation_steps="Verified via Webanalyze technology rules.",
            ))
        return findings[:25]


class SslyzeAdapter(_CliScannerBase):
    """#77 SSLyze fast TLS protocol, cipher suite, and certificate chain analyzer."""

    VERSION = "7.0.1"
    tool_name = "sslyze"
    display_name = "SSLyze TLS Analyzer"
    binary_name = "sslyze"
    mode = "dast"
    tier = "STANDARD"
    category = "tls"
    allow_network = True
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        target_url = _require_target_url(context)
        if not target_url:
            return False
        parsed = urllib.parse.urlparse(target_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            return False
        context["tls_host_port"] = f"{parsed.hostname}:{parsed.port or 443}"
        return True

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, "--json_out=-", str(context["tls_host_port"])]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        target_url = str(context.get("target_url") or context.get("tls_host_port") or "")
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for srv in data.get("server_scan_results", []) or []:
            cmds = (srv.get("scan_result") or {})
            for proto_key, label in (("ssl_2_0_cipher_suites", "SSL 2.0"), ("ssl_3_0_cipher_suites", "SSL 3.0"), ("tls_1_0_cipher_suites", "TLS 1.0"), ("tls_1_1_cipher_suites", "TLS 1.1")):
                res = ((cmds.get(proto_key) or {}).get("result") or {})
                accepted = res.get("accepted_cipher_suites") or []
                if accepted:
                    findings.append(RawFinding(
                        rule_id=f"sslyze.deprecated-{proto_key}",
                        title=f"Deprecated `{label}` Protocol Enabled ({len(accepted)} suites)",
                        description=f"`{target_url}` negotiates deprecated `{label}` cipher suites.",
                        category="tls",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        file_path=target_url[:1024],
                        start_line=1,
                        end_line=1,
                        raw_snippet=f"{label}: {len(accepted)} accepted suites",
                        cwe_ids=["CWE-327"],
                        owasp_refs=["A04:2025"],
                        technical_fix=f"Disable `{label}` and enforce TLS 1.2+ (AEAD ECDHE) and TLS 1.3 only.",
                        validation_steps=f"Re-run `sslyze {context.get('tls_host_port')}`.",
                    ))
            cert_res = ((cmds.get("certificate_info") or {}).get("result") or {})
            for dep in cert_res.get("certificate_deployments", []) or []:
                if dep.get("verified_certificate_chain") is None:
                    findings.append(RawFinding(
                        rule_id="sslyze.untrusted-certificate-chain",
                        title="TLS Certificate Chain Failed Trust Validation",
                        description=f"SSLyze could not validate a trusted X.509 certificate chain on `{target_url}`.",
                        category="tls",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        file_path=target_url[:1024],
                        start_line=1,
                        end_line=1,
                        raw_snippet="verified_certificate_chain: null",
                        cwe_ids=["CWE-295"],
                        owasp_refs=["A04:2025"],
                        technical_fix="Serve the complete intermediate CA bundle and ensure leaf certificate SAN & validity dates match.",
                        validation_steps=f"Re-run `sslyze {context.get('tls_host_port')}`.",
                    ))
                    break
        return findings[:25]


class CheckDmarcAdapter(_CliScannerBase):
    """#78 CheckDMARC SPF, DMARC, and DNSSEC domain email-spoofing & DNS posture verifier."""

    VERSION = "5.8.0"
    tool_name = "checkdmarc"
    display_name = "CheckDMARC / DNS Posture"
    binary_name = "checkdmarc"
    mode = "dast"
    tier = "QUICK"
    category = "tls"
    allow_network = True
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        target_url = _require_target_url(context)
        if not target_url:
            return False
        host = (urllib.parse.urlparse(target_url).hostname or "").strip().lower()
        if not host or "." not in host or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            return False
        context["dmarc_domain"] = host
        return True

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, str(context["dmarc_domain"]), "-f", "json", "--skip-tls"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        domain = str(context.get("dmarc_domain") or "")
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        if isinstance(data, list):
            data = data[0] if data else {}
        spf = data.get("spf") or {}
        if not spf.get("valid") or spf.get("error"):
            findings.append(RawFinding(
                rule_id="checkdmarc.missing-or-invalid-spf",
                title=f"Missing or Invalid SPF DNS Record on `{domain}`",
                description=f"SPF verification for `{domain}` reported: {spf.get('error') or 'invalid SPF record'}.",
                category="dast",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=domain,
                start_line=1,
                end_line=1,
                raw_snippet=str(spf.get("error") or "SPF missing")[:200],
                owasp_refs=["A02:2025"],
                technical_fix=f"Publish a strict TXT SPF record (`v=spf1 ... -all`) on `{domain}`.",
                validation_steps=f"Re-run `checkdmarc {domain}`.",
            ))
        dmarc = data.get("dmarc") or {}
        p_val = (((dmarc.get("tags") or {}).get("p") or {}).get("value") or "").lower()
        if not dmarc.get("valid") or dmarc.get("error"):
            findings.append(RawFinding(
                rule_id="checkdmarc.missing-dmarc",
                title=f"Missing DMARC Anti-Spoofing Policy (`_dmarc.{domain}`)",
                description=f"DMARC verification for `{domain}` reported: {dmarc.get('error') or 'missing DMARC record'}.",
                category="dast",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=domain,
                start_line=1,
                end_line=1,
                raw_snippet=str(dmarc.get("error") or "DMARC missing")[:200],
                owasp_refs=["A02:2025"],
                technical_fix=f"Publish `_dmarc.{domain}` TXT `v=DMARC1; p=quarantine;` or `p=reject;`.",
                validation_steps=f"Re-run `checkdmarc {domain}`.",
            ))
        elif p_val == "none":
            findings.append(RawFinding(
                rule_id="checkdmarc.dmarc-policy-none",
                title=f"DMARC Policy Set to Monitoring-Only `p=none` on `{domain}`",
                description=f"`_dmarc.{domain}` uses `p=none`, permitting spoofed phishing emails to reach inboxes.",
                category="dast",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                file_path=domain,
                start_line=1,
                end_line=1,
                raw_snippet="v=DMARC1; p=none",
                owasp_refs=["A02:2025"],
                technical_fix="Enforce `p=quarantine` or `p=reject` after reviewing DMARC aggregate reports.",
                validation_steps=f"Re-run `checkdmarc {domain}`.",
            ))
        if data.get("dnssec") is False:
            findings.append(RawFinding(
                rule_id="checkdmarc.dnssec-disabled",
                title=f"DNSSEC Not Enabled for `{domain}`",
                description=f"Domain `{domain}` does not have DNSSEC signed delegation.",
                category="dast",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                file_path=domain,
                start_line=1,
                end_line=1,
                raw_snippet="dnssec: false",
                owasp_refs=["A02:2025"],
                technical_fix="Enable DNSSEC DS signing at your domain registrar and authoritative DNS provider.",
                validation_steps=f"Verify `dig +dnssec {domain}` returns `ad` flag.",
            ))
        return findings


class CryptolyzerAdapter(_CliScannerBase):
    """#79 Cryptolyzer TLS handshake & cryptographic key-exchange hardness analyzer."""

    VERSION = "1.0.0"
    tool_name = "cryptolyzer"
    display_name = "Cryptolyzer Handshake Auditor"
    binary_name = "cryptolyze"
    mode = "dast"
    tier = "DEEP"
    category = "tls"
    allow_network = True
    timeout_seconds = 90
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        target_url = _require_target_url(context)
        if not target_url:
            return False
        parsed = urllib.parse.urlparse(target_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            return False
        context["crypto_target"] = f"{parsed.hostname}:{parsed.port or 443}"
        return True

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, "-o", "json", "tls", "versions", str(context["crypto_target"])]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        target_url = str(context.get("target_url") or context.get("crypto_target") or "")
        low = (stdout or "").lower()
        for legacy in ("tls1_0", "tls1_1", "ssl3", "tls 1.0", "tls 1.1"):
            if legacy in low:
                findings.append(RawFinding(
                    rule_id="cryptolyzer.legacy-tls-version",
                    title=f"Cryptolyzer Detected Legacy Protocol `{legacy}` on `{target_url}`",
                    description=f"Cryptolyzer TLS handshake probe negotiated legacy `{legacy}`.",
                    category="tls",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=target_url[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=legacy,
                    cwe_ids=["CWE-327"],
                    owasp_refs=["A04:2025"],
                    technical_fix="Restrict handshake negotiation strictly to TLS 1.2 and TLS 1.3.",
                    validation_steps=f"Re-run `cryptolyze -o json tls versions {context.get('crypto_target')}`.",
                ))
                break
        return findings
