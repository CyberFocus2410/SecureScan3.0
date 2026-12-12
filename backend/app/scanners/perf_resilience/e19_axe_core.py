"""E19 — Accessibility & Compatibility adapter (axe-core WCAG normalization) (WO-10).

Enforces:
- Verified target ownership (`target_verified=True`) and recorded consent (`consent_recorded=True`)
- Anti-SSRF validation (`verify_perf_target_prerequisites`; `allow_loopback_fixture` strictly loopback-only)
- EngineRegistry E19 capability gate (unavailable/non-active by default)
- WCAG violation normalization to WO-04 CanonicalFinding (`category="accessibility"`)
- Honest failure semantics: crash/timeout/malformed -> Error, unavailable/unverified -> Not Verified
- Parser-boundary secret redaction (`[REDACTED:<type>]`)
"""
from __future__ import annotations

import subprocess
from typing import Any, Callable
from uuid import uuid4

from app.core.config import is_production_environment
from app.core.domain_enums import EvidenceTier
from app.core.tools import find_cli_tool
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text, redact_payload
from app.execution.engine_registry import EngineRegistry
from app.scanners.perf_resilience.base import (
    BasePerfResilienceAdapter,
    verify_perf_target_prerequisites,
)

AxeRunnerCallable = Callable[..., Any]

_AXE_IMPACT_TO_SEVERITY: dict[str, str] = {
    "critical": "CRITICAL",
    "serious": "HIGH",
    "moderate": "MEDIUM",
    "minor": "LOW",
}


class AxeCoreAdapter(BasePerfResilienceAdapter):
    """E19 axe-core WCAG accessibility & compatibility adapter."""

    engine_id = "E19"
    tool_name = "axe-core"
    version = "4.10.2"
    timeout_seconds = 60
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e19_axe_core_accessibility"

    @staticmethod
    def verify_prerequisites(
        *,
        target_url: str,
        target_verified: bool,
        consent_recorded: bool,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        """Enforce ownership, consent, and anti-SSRF before axe-core inspection."""
        return verify_perf_target_prerequisites(
            action_label="E19 axe-core accessibility audit",
            target_url=target_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected axe-core JSON object.")
        if payload.get("error"):
            raise ValueError(f"axe-core runtime error: {redact_evidence_text(str(payload['error']))}")
        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])

        violations = payload.get("violations")
        if not isinstance(violations, list):
            raise ValueError("Expected axe-core JSON payload with 'violations' list.")

        passes = payload.get("passes")
        if passes is not None and not isinstance(passes, list):
            raise ValueError("axe-core 'passes' field must be a list when present.")

        incomplete = payload.get("incomplete")
        if incomplete is not None and not isinstance(incomplete, list):
            raise ValueError("axe-core 'incomplete' field must be a list when present.")

        endpoint = redact_evidence_text(str(payload.get("url") or payload.get("target_url") or "/"))
        records: list[dict[str, Any]] = []

        for idx, v in enumerate(violations):
            if not isinstance(v, dict):
                raise ValueError(f"axe-core violation at index {idx} must be an object.")
            rule_key = str(v.get("id") or "").strip()
            if not rule_key:
                raise ValueError(f"axe-core violation at index {idx} missing required 'id'.")

            impact = str(v.get("impact") or "moderate").strip().lower()
            severity = _AXE_IMPACT_TO_SEVERITY.get(impact, "MEDIUM")
            raw_tags = v.get("tags") or []
            if not isinstance(raw_tags, list):
                raise ValueError(f"axe-core violation '{rule_key}' tags must be a list.")
            wcag_controls = [
                f"WCAG:{str(t).strip()}" for t in raw_tags if str(t).strip()
            ]

            nodes = v.get("nodes") or []
            if not isinstance(nodes, list):
                raise ValueError(f"axe-core violation '{rule_key}' nodes must be a list.")

            node_snippets: list[str] = []
            targets: list[str] = []
            for node in nodes[:5]:
                if not isinstance(node, dict):
                    raise ValueError(f"axe-core node entry in '{rule_key}' must be an object.")
                target_sel = node.get("target")
                if isinstance(target_sel, list) and target_sel:
                    targets.append(redact_evidence_text(" ".join(str(x) for x in target_sel)))
                html_part = node.get("html") or ""
                summary_part = node.get("failureSummary") or ""
                combined = f"{html_part} | {summary_part}".strip(" |")
                if combined:
                    node_snippets.append(redact_evidence_text(combined[:300]))

            help_text = redact_evidence_text(str(v.get("help") or rule_key))
            desc_text = redact_evidence_text(str(v.get("description") or help_text))
            help_url = redact_evidence_text(str(v.get("helpUrl") or ""))

            records.append(
                {
                    "rule_id": f"axe.{rule_key}",
                    "title": f"WCAG Violation ({rule_key}): {help_text}",
                    "description": desc_text,
                    "category": "accessibility",
                    "severity": severity,
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint,
                    "method": "GET",
                    "symbol": targets[0] if targets else None,
                    "snippet": " ; ".join(node_snippets) if node_snippets else help_text,
                    "compliance_controls": wcag_controls,
                    "evidence_state": EvidenceState.FAIL,
                    "metadata": {
                        "impact": impact,
                        "nodes_affected": len(nodes),
                        "targets": targets,
                        "help_url": help_url,
                    },
                }
            )

        if isinstance(incomplete, list):
            for idx, inc in enumerate(incomplete):
                if not isinstance(inc, dict):
                    raise ValueError(f"axe-core incomplete entry at index {idx} must be an object.")
                inc_id = str(inc.get("id") or "").strip()
                if not inc_id:
                    raise ValueError(f"axe-core incomplete entry at index {idx} missing 'id'.")
                inc_tags = [
                    f"WCAG:{str(t).strip()}"
                    for t in (inc.get("tags") or [])
                    if str(t).strip()
                ]
                records.append(
                    {
                        "rule_id": f"axe.incomplete.{inc_id}",
                        "title": f"WCAG Review Needed ({inc_id}): {redact_evidence_text(str(inc.get('help') or inc_id))}",
                        "description": redact_evidence_text(str(inc.get("description") or "Manual review required.")),
                        "category": "accessibility",
                        "severity": _AXE_IMPACT_TO_SEVERITY.get(
                            str(inc.get("impact") or "moderate").lower(), "MEDIUM"
                        ),
                        "confidence": "MEDIUM",
                        "endpoint": endpoint,
                        "method": "GET",
                        "snippet": redact_evidence_text(str(inc.get("help") or inc_id)),
                        "compliance_controls": inc_tags,
                        "evidence_state": EvidenceState.POTENTIAL_GAP,
                    }
                )

        if not records:
            if isinstance(passes, list) and len(passes) > 0:
                records.append(
                    {
                        "rule_id": "pass-axe-core-wcag",
                        "title": f"axe-core WCAG Checks Passed ({len(passes)} rules passed, 0 violations)",
                        "description": f"Evaluated {len(passes)} accessibility rules with zero WCAG violations.",
                        "category": "accessibility",
                        "severity": "INFO",
                        "confidence": "CONFIRMED",
                        "endpoint": endpoint,
                        "method": "GET",
                        "snippet": f"passes={len(passes)}, violations=0",
                        "evidence_state": EvidenceState.PASS,
                    }
                )
            else:
                records.append(
                    {
                        "rule_id": "axe.no_rules_evaluated",
                        "title": "axe-core Evaluated Zero Rules",
                        "description": "axe-core returned zero violations and zero passes; accessibility not verified.",
                        "category": "accessibility",
                        "severity": "INFO",
                        "confidence": "CONFIRMED",
                        "endpoint": endpoint,
                        "method": "GET",
                        "snippet": "passes=0, violations=0",
                        "evidence_state": EvidenceState.NOT_VERIFIED,
                    }
                )

        return records

    def execute_canonical(
        self,
        *,
        target_url: str,
        raw_report: Any = None,
        target_verified: bool,
        consent_recorded: bool,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        runner_fn: AxeRunnerCallable | None = None,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Run axe-core accessibility audit (or normalize axe JSON) into WO-04 findings."""
        exec_ref = f"e19-axe-{uuid4().hex[:12]}"

        ok_pre, pre_msg = self.verify_prerequisites(
            target_url=target_url,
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
                reason=pre_msg or "Refused E19 axe-core audit prerequisites.",
                execution_ref=exec_ref,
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
                    execution_ref=exec_ref,
                )

        payload_to_normalize = raw_report
        if payload_to_normalize is None:
            if runner_fn is not None:
                try:
                    payload_to_normalize = runner_fn(target_url, timeout_seconds=self.timeout_seconds)
                except FileNotFoundError as exc:
                    return self.not_verified_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason=f"axe-core binary unavailable: {exc}",
                        execution_ref=exec_ref,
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
                        reason=f"axe-core audit timed out: {exc}",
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
                        reason=f"axe-core execution failed: {exc}",
                        execution_ref=exec_ref,
                    )
            else:
                if is_production_environment():
                    return self.not_verified_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason="Direct host axe-core subprocess execution is disabled in production; isolated sandbox runner required.",
                        execution_ref=exec_ref,
                    )
                cli_path = find_cli_tool("axe") or find_cli_tool("axe-core")
                if not cli_path:
                    return self.not_verified_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason="axe-core CLI is unavailable in the execution environment.",
                        execution_ref=exec_ref,
                    )
                try:
                    proc = subprocess.run(
                        [cli_path, target_url, "--stdout"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=self.timeout_seconds,
                    )
                except subprocess.TimeoutExpired as exc:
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
                        reason=f"axe-core CLI timed out after {self.timeout_seconds}s: {exc}",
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
                        reason=f"axe-core CLI failed: {exc}",
                        execution_ref=exec_ref,
                    )
                if proc.returncode not in self.valid_exit_codes:
                    return self.error_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        exit_code=proc.returncode,
                        status="FAILED",
                        reason=f"axe-core exited with code {proc.returncode}: {proc.stderr[:400]}",
                        execution_ref=exec_ref,
                    )
                payload_to_normalize = proc.stdout

        return self.normalize_canonical(
            payload_to_normalize,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            execution_ref=exec_ref,
            extra_metadata=redact_payload({"target_url": target_url}),
        )
