"""AuthZ / BOLA multi-account authorization matrix adapter (E08) (WO-08)."""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from app.core.errors import ConsentRequiredError, SSRFBlockedError, TargetNotVerifiedError
from app.core.safe_fetch import assert_safe_target_url
from app.core.security import assert_no_raw_secret
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry
from app.scanners.base import RawFinding, ScannerExecutionResult, ScannerMetadata
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.schemas.enums import EvidenceTier, ScannerName

if TYPE_CHECKING:
    from app.authz.auth_session import AuthRoleSession


class AuthzBolaAdapter(CybersecurityEngineAdapter):
    """Access-Control Matrix / BOLA / BFLA adapter (E08).

    Mandatory prerequisites:
    - Verified target ownership (`target_verified=True`)
    - Recorded consent (`consent_recorded=True`)
    - Two distinct, owned test accounts (`user_a` and `user_b` with distinct user_ids and credentials)
    - EngineRegistry E08 `active` for live remote execution (or fixture client_fn in verified fixture mode)
    """

    VERSION = "1.0.0"
    engine_id = "E08"
    tool_name = "authz_bola"
    version = VERSION
    timeout_seconds = 120
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = None

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="asvs-4.1-api1-api5",
            supported_languages=["HTTP", "REST", "GraphQL"],
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {}

    @staticmethod
    def _has_two_owned_accounts(
        user_a: AuthRoleSession | None,
        user_b: AuthRoleSession | None,
        owned_accounts_verified: bool,
    ) -> tuple[bool, str | None]:
        if not owned_accounts_verified:
            return False, "Refused BOLA matrix check: two test accounts are not verified as owned."
        if user_a is None or user_b is None:
            return False, "Refused BOLA matrix check: requires two distinct owned test accounts (user_a and user_b)."
        if user_a.auth_type == "NONE" or user_b.auth_type == "NONE":
            return False, "Refused BOLA matrix check: both owned test accounts must carry authenticated credentials."
        if not user_a.user_id or not user_b.user_id or user_a.user_id == user_b.user_id:
            return False, "Refused BOLA matrix check: user_a and user_b must have distinct non-empty user_id values."
        cred_a = user_a.token or (tuple(sorted(user_a.cookies.items())) if user_a.cookies else None)
        cred_b = user_b.token or (tuple(sorted(user_b.cookies.items())) if user_b.cookies else None)
        if not cred_a or not cred_b or cred_a == cred_b:
            return False, "Refused BOLA matrix check: user_a and user_b must use distinct owned credentials."
        return True, None

    @classmethod
    def verify_prerequisites(
        cls,
        *,
        base_url: str,
        target_verified: bool,
        consent_recorded: bool,
        user_a: AuthRoleSession | None,
        user_b: AuthRoleSession | None,
        owned_accounts_verified: bool = True,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        if not target_verified:
            msg = "Refused AuthZ/BOLA scan: target ownership is not verified."
            if raise_on_refusal:
                raise TargetNotVerifiedError(msg)
            return False, msg
        if not consent_recorded:
            msg = "Refused AuthZ/BOLA scan: recorded consent is missing."
            if raise_on_refusal:
                raise ConsentRequiredError(msg)
            return False, msg
        if not allow_loopback_fixture:
            try:
                assert_safe_target_url(base_url)
            except SSRFBlockedError as exc:
                if raise_on_refusal:
                    raise
                return False, str(exc)
        ok_accts, acct_msg = cls._has_two_owned_accounts(user_a, user_b, owned_accounts_verified)
        if not ok_accts:
            if raise_on_refusal:
                raise PermissionError(acct_msg)
            return False, acct_msg
        return True, None

    def execute(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> ScannerExecutionResult:
        ctx = context or {}
        base_url = str(ctx.get("base_url") or "")
        target_verified = bool(ctx.get("target_verified", False))
        consent_recorded = bool(ctx.get("consent_recorded", False))
        user_a: AuthRoleSession | None = ctx.get("user_a")
        user_b: AuthRoleSession | None = ctx.get("user_b")
        admin: AuthRoleSession | None = ctx.get("admin")
        owned_accounts_verified = bool(ctx.get("owned_accounts_verified", True))
        allow_loopback = bool(ctx.get("allow_loopback_fixture", False))
        raise_on_refusal = bool(ctx.get("raise_on_refusal", False))

        ok_pre, refusal_msg = self.verify_prerequisites(
            base_url=base_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            user_a=user_a,
            user_b=user_b,
            owned_accounts_verified=owned_accounts_verified,
            allow_loopback_fixture=allow_loopback,
            raise_on_refusal=raise_on_refusal,
        )
        if not ok_pre:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_VERIFIED",
                duration_ms=0,
                source_tool=self.tool_name,
                error_code="AUTHZ_PREREQUISITES_UNVERIFIED",
                error_message=refusal_msg,
            )

        routes = ctx.get("routes")
        if not isinstance(routes, list):
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=0,
                source_tool=self.tool_name,
                exit_code=2,
                error_code="MALFORMED_REPORT",
                error_message="Expected 'routes' list for AuthZ/BOLA matrix evaluation.",
            )

        client_fn: Callable[..., Any] | None = ctx.get("client_fn")
        try:
            from app.authz.matrix_engine import AccessControlMatrixEngine

            engine = AccessControlMatrixEngine(
                base_url=base_url,
                user_a=user_a,
                user_b=user_b,
                admin=admin,
            )
            findings, passes = engine.evaluate_matrix(routes, client_fn=client_fn)
        except TimeoutError as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="TIMEOUT",
                duration_ms=self.timeout_seconds * 1000,
                source_tool=self.tool_name,
                exit_code=124,
                error_code="TIMEOUT",
                error_message=redact_evidence_text(str(exc)),
            )
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=0,
                source_tool=self.tool_name,
                exit_code=2,
                error_code="CRASH",
                error_message=redact_evidence_text(str(exc)),
            )

        all_items = [*findings, *passes]
        tokens = [
            s.token for s in (user_a, user_b, admin) if s and s.token
        ] + [
            v for s in (user_a, user_b, admin) if s and s.cookies for v in s.cookies.values()
        ]
        for rf in all_items:
            rf.source_tool = self.tool_name
            rf.source_version = self.VERSION
            rf.raw_metadata.setdefault("endpoint", rf.file_path)
            rf.raw_metadata.setdefault("tier", EvidenceTier.E5_RUNTIME_TEST)
            self.redact_raw_finding(rf)
            for tok in tokens:
                assert_no_raw_secret(rf.raw_snippet, tok)
                assert_no_raw_secret(rf.description, tok)
                assert_no_raw_secret(rf.title, tok)

        return ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.VERSION,
            status="COMPLETED",
            duration_ms=20,
            raw_findings=all_items,
            source_tool=self.tool_name,
            exit_code=0,
        )

    def parse(self, execution_result: ScannerExecutionResult, **kwargs: Any) -> list[RawFinding]:
        for rf in execution_result.raw_findings:
            self.redact_raw_finding(rf)
        return execution_result.raw_findings

    def execute_canonical(
        self,
        worktree_dir: Path,
        *,
        base_url: str,
        target_verified: bool,
        consent_recorded: bool,
        user_a: AuthRoleSession | None,
        user_b: AuthRoleSession | None,
        routes: list[dict[str, Any]],
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        admin: AuthRoleSession | None = None,
        client_fn: Callable[..., Any] | None = None,
        owned_accounts_verified: bool = True,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        registry: EngineRegistry | None = None,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Execute two-account BOLA matrix check behind ownership, consent, and EngineRegistry gates."""
        ok_pre, refusal_msg = self.verify_prerequisites(
            base_url=base_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            user_a=user_a,
            user_b=user_b,
            owned_accounts_verified=owned_accounts_verified,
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
                reason=refusal_msg or "AuthZ/BOLA prerequisites not satisfied.",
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

        exec_res = self.execute(
            worktree_dir,
            {
                "base_url": base_url,
                "target_verified": target_verified,
                "consent_recorded": consent_recorded,
                "user_a": user_a,
                "user_b": user_b,
                "admin": admin,
                "routes": routes,
                "client_fn": client_fn,
                "owned_accounts_verified": owned_accounts_verified,
                "allow_loopback_fixture": allow_loopback_fixture,
                "raise_on_refusal": raise_on_refusal,
            },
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
            exit_code=exec_res.exit_code,
            status=exec_res.status,
            error_message=exec_res.error_message,
        )
