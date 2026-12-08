"""Modular Defensive Security Playbooks for Swarm Agents (inspired by usestrix/strix skills)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SecurityPlaybook:
    """Bounded defensive verification checklist injected into Swarm agent context."""

    skill_id: str
    category: str
    title: str
    verification_steps: tuple[str, ...]
    false_positive_checks: tuple[str, ...]
    remediation_pattern: str


_PLAYBOOKS: tuple[SecurityPlaybook, ...] = (
    SecurityPlaybook(
        skill_id="strix.vuln.bola_idor",
        category="bola",
        title="Broken Object Level Authorization (BOLA / IDOR) Verification",
        verification_steps=(
            "Inspect route dependencies for central tenant/object authorization (`authorize_*_access`, `require_org_permission`).",
            "Verify object lookup filters by both `resource_id` AND `organization_id`/`project_id`.",
            "Confirm cross-tenant probes return 403 or 404 without leaking existence.",
        ),
        false_positive_checks=(
            "Endpoint already enforces `Depends(require_org_permission(...))` or `require_csrf_and_origin` scoped to `validated.user.id`.",
        ),
        remediation_pattern="Enforce central default-deny `require_authorized(...)` before reading or mutating any tenant-scoped resource.",
    ),
    SecurityPlaybook(
        skill_id="strix.vuln.injection",
        category="injection",
        title="SQL & Command Injection Verification",
        verification_steps=(
            "Trace user-controlled parameters from FastAPI query/body/path into DB queries or subprocess calls.",
            "Verify SQL uses SQLAlchemy ORM / bound parameters (`:param`) rather than f-strings or `%` formatting.",
            "Verify subprocess invocations pass argument lists with `shell=False`.",
        ),
        false_positive_checks=(
            "Pattern appears inside a scanner rule definition, test fixture, or Alembic DDL migration with static table names.",
        ),
        remediation_pattern="Use parameterized SQLAlchemy queries and argument-list subprocess calls without shell interpolation.",
    ),
    SecurityPlaybook(
        skill_id="strix.vuln.ssrf",
        category="ssrf",
        title="Server-Side Request Forgery (SSRF) Verification",
        verification_steps=(
            "Confirm outbound HTTP clients call `assert_safe_target_url(...)` before connecting.",
            "Verify scheme allowlist (`https` only in production), DNS resolution checks, and blocking of loopback, RFC1918, link-local, and cloud metadata IPs.",
            "Verify redirects (`follow_redirects=False` or re-validated redirect targets) cannot pivot to internal hosts.",
        ),
        false_positive_checks=(
            "URL host is strictly pinned to an allowlisted domain (e.g. `github.com`) with HTTPS enforced.",
        ),
        remediation_pattern="Route all outbound fetches through `assert_safe_target_url` with redirect re-validation and private-IP blocking.",
    ),
    SecurityPlaybook(
        skill_id="strix.vuln.secrets",
        category="secrets",
        title="Credential & Secret Exposure Verification",
        verification_steps=(
            "Confirm whether the flagged value is a live credential/key or a placeholder/test fixture.",
            "Verify parser-boundary redaction (`[REDACTED:<type>]`) prevents raw secrets from reaching DB, logs, UI, or exports.",
        ),
        false_positive_checks=(
            "Public OAuth token endpoint URLs, enum constants (`PASS`), or `.env.example` empty placeholders.",
        ),
        remediation_pattern="Rotate any exposed live credential, move to environment/secret manager injection, and keep `.env` untracked.",
    ),
    SecurityPlaybook(
        skill_id="strix.vuln.llm_prompt_injection",
        category="ai_security",
        title="LLM Prompt Injection & Output Boundary Verification",
        verification_steps=(
            "Verify untrusted repository/user text is wrapped in explicit delimiters before prompt assembly.",
            "Confirm LLM output is strictly validated by Pydantic v2 schemas (`extra='forbid'`) and cannot select tools, scopes, or credentials.",
        ),
        false_positive_checks=(
            "Prompt template constants inside `backend/app/remediation/` or `backend/app/swarm/` that only format redacted metadata.",
        ),
        remediation_pattern="Delimit untrusted inputs, enforce `ModelOutputValidationError` on schema mismatch, and keep agent permissions read-only/narrow.",
    ),
    SecurityPlaybook(
        skill_id="strix.vuln.headers_dast",
        category="dast",
        title="HTTP Security Headers & Runtime Exposure Verification",
        verification_steps=(
            "Verify `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options` on responses.",
            "Verify session cookies carry `HttpOnly`, `Secure` (in production), and `SameSite=Lax`/`Strict`.",
        ),
        false_positive_checks=(
            "HSTS is not required on local HTTP development origins (`127.0.0.1` / `localhost`).",
        ),
        remediation_pattern="Enforce security response headers in `SecurityHeadersMiddleware` and reverse proxy configuration.",
    ),
)


class SecurityPlaybookRegistry:
    """Lookup defensive verification playbooks by finding category or rule_id."""

    @staticmethod
    def list_all() -> list[SecurityPlaybook]:
        return list(_PLAYBOOKS)

    @staticmethod
    def match_for_finding(category: str | None, rule_id: str | None) -> list[SecurityPlaybook]:
        cat = (category or "").lower()
        rid = (rule_id or "").lower()
        matched: list[SecurityPlaybook] = []
        for pb in _PLAYBOOKS:
            if (
                pb.category in cat
                or pb.category in rid
                or ("bola" in rid and pb.category == "bola")
                or ("idor" in rid and pb.category == "bola")
                or ("sql" in rid and pb.category == "injection")
                or ("ssrf" in rid and pb.category == "ssrf")
                or ("secret" in rid and pb.category == "secrets")
                or ("llm" in rid and pb.category == "ai_security")
                or ("httpx" in rid and pb.category == "dast")
                or ("nuclei" in rid and pb.category == "dast")
            ):
                matched.append(pb)
        return matched
