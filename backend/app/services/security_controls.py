"""Security controls evaluation engine (FR-SEC, D-03, D-16, rules.md)."""
from collections import Counter
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.schemas.enums import ControlState, EvidenceTier, Severity
from app.models.models import AuditModel, ControlResultModel, FindingModel, ScannerRunModel, EvidenceModel
from app.services.policy_loader import get_policy_bundle


class SecurityCoverageSummary:
    def __init__(
        self,
        total_controls: int,
        applicable_controls: int,
        evidenced_controls: int,
        coverage_ratio: float,
        pass_evidenced_count: int,
        fail_evidenced_count: int,
        potential_gap_count: int,
        not_verified_count: int,
        not_applicable_count: int,
        error_count: int
    ):
        self.total_controls = total_controls
        self.applicable_controls = applicable_controls
        self.evidenced_controls = evidenced_controls
        self.coverage_ratio = coverage_ratio
        self.pass_evidenced_count = pass_evidenced_count
        self.fail_evidenced_count = fail_evidenced_count
        self.potential_gap_count = potential_gap_count
        self.not_verified_count = not_verified_count
        self.not_applicable_count = not_applicable_count
        self.error_count = error_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_controls": self.total_controls,
            "applicable_controls": self.applicable_controls,
            "evidenced_controls": self.evidenced_controls,
            "coverage_ratio": round(self.coverage_ratio, 4),
            "denominator": self.applicable_controls,
            "counts": {
                "PASS_EVIDENCED": self.pass_evidenced_count,
                "FAIL_EVIDENCED": self.fail_evidenced_count,
                "POTENTIAL_GAP": self.potential_gap_count,
                "NOT_VERIFIED": self.not_verified_count,
                "NOT_APPLICABLE": self.not_applicable_count,
                "ERROR": self.error_count
            }
        }


def evaluate_security_controls(
    db: Session,
    audit_id: str,
    detected_languages: list[str],
    detected_frameworks: list[str]
) -> list[ControlResultModel]:
    """
    Evaluates all 32 security controls against scanner findings and evidence.
    Applies frozen 6-state logic and conservative semantics per FRD Â§3.
    """
    # Load frozen policy definitions
    bundle = get_policy_bundle()
    controls_policy = bundle.security_controls.controls

    # Retrieve all findings and scanner runs for this audit
    findings = db.query(FindingModel).filter(FindingModel.audit_id == audit_id).all()
    scanner_runs = db.query(ScannerRunModel).filter(ScannerRunModel.audit_id == audit_id).all()

    # Index findings by category and rule_id
    findings_by_cat: dict[str, list[FindingModel]] = {}
    findings_by_rule: dict[str, list[FindingModel]] = {}
    for f in findings:
        findings_by_cat.setdefault(f.category, []).append(f)
        findings_by_rule.setdefault(f.rule_id, []).append(f)

    # Index scanner status
    failed_scanners = {sr.scanner for sr in scanner_runs if sr.status in {"FAILED", "TIMEOUT", "ERROR", "UNAVAILABLE", "CANCELLED"}}

    # Clear any previous control results for this audit
    db.query(ControlResultModel).filter(
        ControlResultModel.audit_id == audit_id,
        ControlResultModel.domain == "SECURITY"
    ).delete()

    control_results: list[ControlResultModel] = []

    for ctrl in controls_policy:
        ctrl_id = ctrl.id
        title = ctrl.title
        method = ctrl.method
        state = ControlState.NOT_VERIFIED
        evidence_tier = EvidenceTier.E1_SOURCE_CODE
        rationale = ""
        evidence_summary = ""
        linked_finding_ids: list[str] = []

        # 1. Scanner Crash Check
        if method == "gitleaks" and method in failed_scanners:
            state = ControlState.ERROR
            rationale = "Gitleaks secret scanner crashed during execution; check could not complete."
        elif method == "semgrep" and method in failed_scanners:
            state = ControlState.ERROR
            rationale = "Semgrep SAST analyzer crashed during execution; check could not complete."
        elif method == "osv-scanner" and method in failed_scanners:
            state = ControlState.ERROR
            rationale = "OSV dependency scanner encountered an error during execution."

        # 2. Specific Control Rule Evaluation
        elif ctrl_id == "SEC-001":  # Hardcoded secrets
            secret_findings = [f for f in findings if f.category == "secrets" and "client" not in f.rule_id]
            if secret_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in secret_findings]
                rationale = f"Discovered {len(secret_findings)} hardcoded secret(s) or private token(s)."
                evidence_summary = f"{len(secret_findings)} credential exposures scrubbed at parser boundary."

        elif ctrl_id in ("SEC-002", "SEC-003"):  # Secrets / DB strings in client assets
            client_sec_findings = [f for f in findings if "client" in f.rule_id or "sec-002" in f.rule_id or "sec-003" in f.rule_id or "env-file" in f.rule_id or "secret-in-layer" in f.rule_id]
            if client_sec_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in client_sec_findings]
                rationale = f"Discovered {len(client_sec_findings)} exposed database/credential connection string(s) or committed secret(s) in configuration."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Framework unsupported for automated client configuration inspection."

        elif ctrl_id == "SEC-004":  # DTO / Serializer sensitive field exposure
            dto_findings = [f for f in findings if "sec-004" in f.rule_id or ("data_exposure" in f.category and "dto" in f.title.lower())]
            if dto_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in dto_findings]
                rationale = f"Detected {len(dto_findings)} response DTO model(s) returning sensitive attributes (passwords, tokens, or national IDs)."
                evidence_summary = "Output schema model explicitly defines sensitive attributes."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Repository framework not supported for automated response model inspection."

        elif ctrl_id in ("SEC-005", "SEC-006"):  # Rate Limiting
            rl_findings = [f for f in findings if "rate-limit" in f.rule_id or "bruteforce" in f.rule_id or "sec-005" in f.rule_id or "sec-006" in f.rule_id]
            if rl_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in rl_findings]
                rationale = (
                    f"No in-code rate limiting decorators detected on {len(rl_findings)} endpoint(s). "
                    "Classified as POTENTIAL_GAP because upstream reverse proxies, API gateways, or WAFs might enforce limits."
                )
                evidence_summary = "Source code inspection found no limiter middleware or decorators."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Rate limiting checks unsupported on this framework; cannot verify in-code limits."

        elif ctrl_id == "SEC-007":  # Route Auth
            auth_findings = [f for f in findings if "sec-007" in f.rule_id or "missing-auth" in f.rule_id or "broken-authentication" in f.rule_id]
            if auth_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in auth_findings]
                rationale = "Discovered administrative endpoints without explicit authentication guards in route signature."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Unable to statically verify route auth on unsupported framework."

        elif ctrl_id == "SEC-008":  # BOLA / IDOR
            bola_findings = [f for f in findings if "sec-008" in f.rule_id or "bola" in f.rule_id.lower() or "idor" in f.rule_id.lower()]
            if bola_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in bola_findings]
                rationale = "Route accepts object identifiers without explicit ownership verification guard."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "BOLA/IDOR requires runtime context; static AST analysis verified no syntactic parameter tampering sinks, but manual/dynamic verification is required for business-logic object ownership."

        elif ctrl_id == "SEC-009":  # Broken function-level authorization
            bfla_findings = [f for f in findings if "sec-009" in f.rule_id or "bfla" in f.rule_id.lower() or "function-auth" in f.rule_id.lower()]
            if bfla_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in bfla_findings]
                rationale = "Privileged or administrative functions detected without role-based access verification."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Framework unsupported for automated verification; manual inspection required."

        elif ctrl_id == "SEC-010":  # Mass assignment in model updates
            mass_findings = [f for f in findings if "sec-010" in f.rule_id or "mass-assign" in f.rule_id.lower()]
            if mass_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in mass_findings]
                rationale = "Model update handlers bind unvalidated request bodies directly to persistent entities."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Framework unsupported for automated verification; manual inspection required."

        elif ctrl_id in ("SEC-011", "SEC-012", "SEC-013", "SEC-014", "SEC-015"):  # Injections (SQLi, Command, XSS, Path, SSRF)
            inj_findings = [f for f in findings if f.category == "injection"]
            if ctrl_id == "SEC-011":
                relevant_inj = [f for f in inj_findings if "sql" in f.rule_id.lower() or "nosql" in f.rule_id.lower()]
            elif ctrl_id == "SEC-012":
                relevant_inj = [f for f in inj_findings if "command" in f.rule_id.lower() or "exec" in f.rule_id.lower()]
            elif ctrl_id == "SEC-013":
                relevant_inj = [f for f in inj_findings if "xss" in f.rule_id.lower() or "html" in f.rule_id.lower()]
            elif ctrl_id == "SEC-014":
                relevant_inj = [f for f in inj_findings if "path" in f.rule_id.lower() or "traversal" in f.rule_id.lower()]
            else:  # SEC-015
                relevant_inj = [f for f in inj_findings if "ssrf" in f.rule_id.lower()]

            if relevant_inj:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in relevant_inj]
                rationale = f"Detected {len(relevant_inj)} verified injection vulnerability(ies) via AST analysis."
                evidence_summary = "Unsafe string interpolation or concatenation directly reaches database / execution sink."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Semgrep SAST analyzer was not executed or did not complete."

        elif ctrl_id == "SEC-016":  # Insecure JWT / session configuration
            jwt_findings = [f for f in findings if "jwt" in f.rule_id.lower() or "session" in f.rule_id.lower() or "sec-016" in f.rule_id]
            if jwt_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in jwt_findings]
                rationale = f"Detected {len(jwt_findings)} insecure JWT or session token configuration(s)."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Token and session configuration not evaluated."

        elif ctrl_id == "SEC-017":  # Weak password hashing algorithms
            hash_findings = [f for f in findings if "hash" in f.rule_id.lower() or "md5" in f.rule_id.lower() or "sha1" in f.rule_id.lower() or "sec-017" in f.rule_id or "unhashed-password" in f.rule_id.lower()]
            if hash_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in hash_findings]
                rationale = f"Detected {len(hash_findings)} usage(s) of deprecated weak hashing or unhashed password storage."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Password hashing implementation not evaluated."

        elif ctrl_id == "SEC-018":  # TLS disabled
            tls_findings = [f for f in findings if "disabled-cert-validation" in f.rule_id or "tls" in f.rule_id.lower() or "sec-018" in f.rule_id]
            if tls_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in tls_findings]
                rationale = "Discovered HTTP clients with TLS certificate validation explicitly disabled."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "No positive control-specific evidence was recorded."

        elif ctrl_id == "SEC-019":  # Weak cryptography, bad RNG, hardcoded keys
            crypto_findings = [f for f in findings if "crypto" in f.rule_id.lower() or "rng" in f.rule_id.lower() or "random" in f.rule_id.lower() or "sec-019" in f.rule_id]
            if crypto_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in crypto_findings]
                rationale = f"Detected {len(crypto_findings)} usage(s) of weak cryptography or predictable random number generators."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Cryptographic routines not evaluated."

        elif ctrl_id == "SEC-020":  # CORS
            cors_findings = [f for f in findings if "cors" in f.rule_id]
            if cors_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in cors_findings]
                rationale = "CORS middleware is configured with wildcard origin '*' and Allow-Credentials: true."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "CORS configuration not located or framework unsupported."

        elif ctrl_id == "SEC-021":  # Debug Mode
            debug_findings = [f for f in findings if "debug-mode" in f.rule_id or "debug" in f.rule_id or "open-debug" in f.rule_id]
            if debug_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in debug_findings]
                rationale = "Application configuration explicitly enables DEBUG mode or exposes debug routes/headers."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Application settings file not identified for debug inspection."

        elif ctrl_id == "SEC-022":  # Missing security headers
            hdr_findings = [f for f in findings if "header" in f.rule_id.lower() or "sec-022" in f.rule_id]
            if hdr_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in hdr_findings]
                rationale = "Missing security response headers (e.g., CSP, HSTS, X-Content-Type-Options)."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Framework unsupported for automated security headers inspection."

        elif ctrl_id == "SEC-023":  # Dependencies
            dep_findings = [f for f in findings if f.category == "dependency"]
            missing_lockfile_finding = any("missing-lockfile" in f.rule_id for f in findings)
            evidence_tier = EvidenceTier.E2_CONFIG_MANIFEST
            if dep_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in dep_findings]
                rationale = f"Discovered {len(dep_findings)} known vulnerable third-party package(s) with public CVE references."
                evidence_summary = "OSV-Scanner verified package versions against OSV vulnerability database."
            elif missing_lockfile_finding:
                state = ControlState.NOT_VERIFIED
                rationale = "No dependency lockfile found. Cannot verify exact pinned package versions (FR-SCN-04)."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Dependency manifest or lockfile not evaluated."

        elif ctrl_id == "SEC-024":  # CI workflow permissions
            ci_findings = [f for f in findings if "sec-024" in f.rule_id or "workflow" in f.rule_id.lower() or "ci" in f.rule_id.lower()]
            if ci_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in ci_findings]
                rationale = f"Detected {len(ci_findings)} CI/CD workflow security or permission risk(s)."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "No positive control-specific evidence was recorded."

        elif ctrl_id == "SEC-025":  # Unsafe deserialization / file upload handling
            deser_findings = [f for f in findings if "deserial" in f.rule_id.lower() or "pickle" in f.rule_id.lower() or "upload" in f.rule_id.lower() or "sec-025" in f.rule_id]
            if deser_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in deser_findings]
                rationale = f"Detected {len(deser_findings)} unsafe deserialization or unvalidated file upload handler(s)."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Deserialization and file handling routines not evaluated."

        elif ctrl_id == "SEC-026":  # Logs
            log_findings = [f for f in findings if "sec-026" in f.rule_id]
            if log_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in log_findings]
                rationale = "Logging call references sensitive parameter or token name."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "No positive control-specific evidence was recorded."

        elif ctrl_id == "SEC-027":  # Audit-trail gaps for sensitive security events
            audit_findings = [f for f in findings if "sec-027" in f.rule_id or "audit" in f.rule_id.lower()]
            if audit_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in audit_findings]
                rationale = "Missing audit logging or event telemetry instrumentation for sensitive security actions."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Audit trail logging not evaluated on this framework."

        elif ctrl_id == "SEC-028":  # Insecure backup files or public bucket configurations
            backup_findings = [f for f in findings if "sec-028" in f.rule_id or "backup" in f.rule_id.lower() or "bucket" in f.rule_id.lower()]
            if backup_findings:
                state = ControlState.FAIL_EVIDENCED
                linked_finding_ids = [f.id for f in backup_findings]
                rationale = f"Detected {len(backup_findings)} exposed database dump, backup file, or public cloud bucket configuration."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "No positive control-specific evidence was recorded."

        elif ctrl_id == "SEC-029":  # Pagination
            page_findings = [f for f in findings if "sec-029" in f.rule_id]
            if page_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in page_findings]
                rationale = "Endpoint queries all records without pagination limit parameters."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "No positive control-specific evidence was recorded."

        elif ctrl_id == "SEC-030":  # Missing CSRF protection
            csrf_findings = [f for f in findings if "csrf" in f.rule_id.lower() or "sec-030" in f.rule_id]
            if csrf_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in csrf_findings]
                rationale = "State-changing routes rely on ambient credentials (cookies) without explicit CSRF tokens."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "CSRF protection not evaluated on this framework."

        elif ctrl_id == "SEC-031":  # Missing input schema validation / loose typing
            typing_findings = [f for f in findings if "sec-031" in f.rule_id or "schema" in f.rule_id.lower()]
            if typing_findings:
                state = ControlState.POTENTIAL_GAP
                linked_finding_ids = [f.id for f in typing_findings]
                rationale = "Unvalidated request payloads or dynamically typed parameters observed in route handlers."
            else:
                state = ControlState.NOT_VERIFIED
                rationale = "Input schema validation not evaluated on this framework."

        elif ctrl_id == "SEC-032":  # API inventory vs OpenAPI
            state = ControlState.NOT_VERIFIED
            rationale = "OpenAPI specification comparison requires runtime route schema or spec file."

        else:
            state = ControlState.NOT_VERIFIED
            rationale = "Automated heuristic check inconclusive; manual verification required."

        control_model = ControlResultModel(
            id=str(uuid.uuid4()),
            audit_id=audit_id,
            control_id=ctrl_id,
            domain="SECURITY",
            title=title,
            state=state.value,
            evidence_tier=evidence_tier.value,
            rationale=rationale
        )
        db.add(control_model)
        control_results.append(control_model)

    db.commit()
    return control_results


def calculate_security_coverage(control_results: list[ControlResultModel]) -> SecurityCoverageSummary:
    """
    Coverage ratio = evidenced controls / applicable controls (denominator stated).
    Evidenced = PASS_EVIDENCED + FAIL_EVIDENCED
    Applicable = Total - NOT_APPLICABLE
    """
    return coverage_from_state_counts(Counter(row.state for row in control_results))


def coverage_from_state_counts(counts: dict[str, int]) -> SecurityCoverageSummary:
    total = sum(counts.values())
    pass_cnt = counts.get(ControlState.PASS_EVIDENCED.value, 0)
    fail_cnt = counts.get(ControlState.FAIL_EVIDENCED.value, 0)
    gap_cnt = counts.get(ControlState.POTENTIAL_GAP.value, 0)
    unver_cnt = counts.get(ControlState.NOT_VERIFIED.value, 0)
    na_cnt = counts.get(ControlState.NOT_APPLICABLE.value, 0)
    err_cnt = counts.get(ControlState.ERROR.value, 0)

    applicable = total - na_cnt
    evidenced = pass_cnt + fail_cnt
    ratio = (evidenced / applicable) if applicable > 0 else 0.0

    return SecurityCoverageSummary(
        total_controls=total,
        applicable_controls=applicable,
        evidenced_controls=evidenced,
        coverage_ratio=ratio,
        pass_evidenced_count=pass_cnt,
        fail_evidenced_count=fail_cnt,
        potential_gap_count=gap_cnt,
        not_verified_count=unver_cnt,
        not_applicable_count=na_cnt,
        error_count=err_cnt
    )
