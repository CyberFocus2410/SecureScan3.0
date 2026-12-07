"""Unit tests for Sentinel continuous monitoring, enrollment, quotas, §23 categories, dedupe, and telemetry (WO-14)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import PrincipalType, RoleKey
from app.core.db import Base
from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.core.security import assert_no_raw_secret
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleMachine,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    IllegalLifecycleTransitionError,
    sha256_hex,
)
from app.monitoring import (
    ALL_MONITORING_CATEGORIES,
    AlertRouter,
    CredentialScopeError,
    EnrollmentValidationError,
    MonitoringCategory,
    MonitoringEnrollmentStore,
    MonitoringMetricsRegistry,
    MonitoringQuotaExceededError,
    MonitoringQuotaManager,
    MonitoringQuotaPolicy,
    SentinelMonitor,
    TargetNotEnrolledError,
    scope_for_category,
)
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
import app.models  # noqa: F401

pytestmark = pytest.mark.monitoring


def _make_db(tmp_path: Path):
    engine = create_engine(
        "sqlite:///" + (tmp_path / "mon_unit.db").as_posix(),
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _setup_tenant(db, slug: str):
    owner = create_user(db, display_name=f"Owner {slug}")
    org = create_organization(db, name=f"Org {slug}", slug=f"org-{slug}", created_by_user_id=owner.id)
    proj = create_project(db, organization_id=org.id, name=f"Proj {slug}", slug=f"proj-{slug}")
    add_organization_membership(db, organization_id=org.id, user_id=owner.id, role_key=RoleKey.ORG_OWNER.value)
    add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=owner.id, role_key=RoleKey.ORG_OWNER.value)
    db.commit()
    principal = AuthenticatedPrincipal(
        user_id=owner.id,
        principal_type=PrincipalType.HUMAN_USER,
        is_active=True,
    )
    return org, proj, principal


def _sample_ev_ref(ev_id: str) -> EvidenceReference:
    return EvidenceReference(
        evidence_id=ev_id,
        storage_uri=f"file:///evidence/{ev_id}.enc",
        artifact_digest_sha256=sha256_hex(ev_id),
        tier=EvidenceTier.E5_RUNTIME_TEST,
        redacted_excerpt="sanitized",
    )


def _make_verified_fixed_finding(
    *,
    organization_id: str,
    project_id: str,
    asset_id: str,
    canonical_rule_id: str,
    location: FindingLocation,
    fingerprint: str,
) -> CanonicalFinding:
    prov = FindingProvenance(
        engine_id="sentinel.dependency_cve_advisory",
        tool_version="3.0.0",
        repo_revision="abc123",
        environment="production",
        scope="sbom",
        digest=sha256_hex("prov"),
        validation_method="osv_check",
    )
    f0 = CanonicalFinding(
        organization_id=organization_id,
        project_id=project_id,
        scan_id="scan-0",
        asset_id=asset_id,
        category="dependency",
        title="Vulnerable dependency",
        description="Initial finding",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        evidence_state=EvidenceState.FAIL,
        engine_id="osv-scanner",
        engine_version="1.9.1",
        rule_id=canonical_rule_id,
        canonical_rule_id=canonical_rule_id,
        location=location,
        provenance=prov,
        authorization=AuthorizationMetadata(organization_id=organization_id, project_id=project_id),
        fingerprint=fingerprint,
    )
    f1, _ = FindingLifecycleMachine.transition(f0, FindingLifecycleState.INVESTIGATING, actor_id="eng-1")
    f2, _ = FindingLifecycleMachine.transition(f1, FindingLifecycleState.CORROBORATED, actor_id="eng-1")
    f3, _ = FindingLifecycleMachine.transition(
        f2, FindingLifecycleState.VALIDATED, actor_id="eng-1", new_evidence_references=[_sample_ev_ref("ev-val")]
    )
    f4, _ = FindingLifecycleMachine.transition(
        f3, FindingLifecycleState.PATCH_PROPOSED, actor_id="dev-1", patch_ref="pr#101"
    )
    f5, _ = FindingLifecycleMachine.transition(f4, FindingLifecycleState.RETESTING, actor_id="runner-1")
    f6, _ = FindingLifecycleMachine.transition(
        f5, FindingLifecycleState.VERIFIED_FIXED, actor_id="eng-2", new_evidence_references=[_sample_ev_ref("ev-fix")]
    )
    return f6


def test_unenrolled_targets_never_touched_strict_refusal(tmp_path: Path):
    engine, Session = _make_db(tmp_path)
    try:
        db = Session()
        org, proj, principal = _setup_tenant(db, "refusal")
        sentinel = SentinelMonitor()

        touched = False

        def _should_never_run(target, cred_token):
            nonlocal touched
            touched = True
            return {"days_remaining": 5}

        # 1. Completely unenrolled target
        with pytest.raises(TargetNotEnrolledError, match="not explicitly enrolled"):
            sentinel.run_check(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="unenrolled-target",
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                observation_provider=_should_never_run,
            )
        assert touched is False

        # 2. Cannot schedule unenrolled target
        with pytest.raises(TargetNotEnrolledError):
            sentinel.scheduler.register_schedule(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="unenrolled-target",
                category=MonitoringCategory.TLS_CERT_EXPIRY,
            )

        # 3. Unverified ownership and missing consent refused at enrollment
        with pytest.raises(TargetNotEnrolledError, match="ownership is not verified"):
            sentinel.enrollment_store.enroll_target(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-unverified",
                target_type="WEBSITE",
                target_uri="https://app.example.test",
                ownership_verified=False,
                consent_granted=True,
                allowed_categories=[MonitoringCategory.TLS_CERT_EXPIRY],
            )
        with pytest.raises(TargetNotEnrolledError, match="consent is required"):
            sentinel.enrollment_store.enroll_target(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-noconsent",
                target_type="WEBSITE",
                target_uri="https://app.example.test",
                ownership_verified=True,
                consent_granted=False,
                allowed_categories=[MonitoringCategory.TLS_CERT_EXPIRY],
            )

        # 4. SSRF & wildcard scope rejection
        with pytest.raises(EnrollmentValidationError, match="SSRF"):
            sentinel.enrollment_store.enroll_target(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-ssrf",
                target_type="API",
                target_uri="http://169.254.169.254/latest/meta-data/",
                ownership_verified=True,
                consent_granted=True,
                allowed_categories=[MonitoringCategory.API_SERVICE_UPTIME_SLA],
            )
        with pytest.raises(EnrollmentValidationError, match="wildcards"):
            sentinel.enrollment_store.enroll_target(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-wildcard",
                target_type="API",
                target_uri="https://api.example.test",
                ownership_verified=True,
                consent_granted=True,
                allowed_categories=[MonitoringCategory.API_SERVICE_UPTIME_SLA],
                credential_scopes=["monitoring:*"],
            )

        # 5. Enrolled only for TLS, not DNS; and paused/revoked refusal
        sentinel.enrollment_store.enroll_target(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="t-tls-only",
            target_type="WEBSITE",
            target_uri="https://app.example.test",
            ownership_verified=True,
            consent_granted=True,
            allowed_categories=[MonitoringCategory.TLS_CERT_EXPIRY],
            credential_scopes=[scope_for_category(MonitoringCategory.TLS_CERT_EXPIRY)],
        )
        with pytest.raises(TargetNotEnrolledError, match="not in enrolled scope"):
            sentinel.run_check(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-tls-only",
                category=MonitoringCategory.DNS_HEADER_DRIFT,
                observation_provider=_should_never_run,
            )
        assert touched is False

        sentinel.enrollment_store.pause_target(
            db, principal=principal, organization_id=org.id, project_id=proj.id, target_id="t-tls-only"
        )
        with pytest.raises(TargetNotEnrolledError, match="PAUSED"):
            sentinel.run_check(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-tls-only",
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                observation_provider=_should_never_run,
            )
        assert touched is False

        sentinel.enrollment_store.resume_target(
            db, principal=principal, organization_id=org.id, project_id=proj.id, target_id="t-tls-only"
        )
        sentinel.enrollment_store.revoke_target(
            db, principal=principal, organization_id=org.id, project_id=proj.id, target_id="t-tls-only"
        )
        with pytest.raises(TargetNotEnrolledError, match="REVOKED"):
            sentinel.run_check(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-tls-only",
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                observation_provider=_should_never_run,
            )
        assert touched is False

        # 6. Expired credential & missing auth principal refusal
        sentinel.enrollment_store.enroll_target(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="t-exp-cred",
            target_type="WEBSITE",
            target_uri="https://exp.example.test",
            ownership_verified=True,
            consent_granted=True,
            allowed_categories=[MonitoringCategory.TLS_CERT_EXPIRY],
            credential_ttl_seconds=60,
            now=datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc),
        )
        with pytest.raises(CredentialScopeError, match="scoped credential"):
            sentinel.run_check(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-exp-cred",
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                observation_provider=_should_never_run,
                now=datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            )
        assert touched is False

        with pytest.raises(AuthorizationDeniedError):
            sentinel.run_check(
                db,
                principal=None,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-exp-cred",
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                observation_provider=_should_never_run,
            )
        assert touched is False
    finally:
        db.close()
        engine.dispose()


def test_all_eight_section_23_monitoring_categories(tmp_path: Path):
    engine, Session = _make_db(tmp_path)
    try:
        db = Session()
        org, proj, principal = _setup_tenant(db, "allcats")
        sentinel = SentinelMonitor()

        sentinel.enrollment_store.enroll_target(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="t-full",
            asset_id="asset-full",
            target_type="SERVICE",
            target_uri="https://service.example.test",
            ownership_verified=True,
            consent_granted=True,
            allowed_categories=ALL_MONITORING_CATEGORIES,
        )

        # Missing observation -> Not Verified (never Pass)
        nv_res = sentinel.run_check(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="t-full",
            category=MonitoringCategory.TLS_CERT_EXPIRY,
            observation=None,
        )
        assert nv_res.evidence_state == EvidenceState.NOT_VERIFIED

        # Probe error -> Error (never Pass)
        err_res = sentinel.run_check(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="t-full",
            category=MonitoringCategory.TLS_CERT_EXPIRY,
            observation={"probe_error": "connection reset"},
        )
        assert err_res.evidence_state == EvidenceState.ERROR
        assert len(err_res.routed_alerts) == 1

        category_fixtures = {
            MonitoringCategory.TLS_CERT_EXPIRY: {"days_remaining": 3, "tls_version": "TLSv1.1"},
            MonitoringCategory.DNS_HEADER_DRIFT: {
                "baseline_headers": {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'"},
                "current_headers": {"Content-Security-Policy": "default-src 'self'"},
                "baseline_dns": {"TXT": ["v=spf1 -all"]},
                "current_dns": {"TXT": ["v=spf1 +all"]},
            },
            MonitoringCategory.DEPENDENCY_CVE_ADVISORY: {
                "dependencies": [{"name": "requests", "version": "2.31.0", "ecosystem": "pypi"}],
                "advisories": [
                    {
                        "cve_id": "CVE-2026-9999",
                        "package": "requests",
                        "ecosystem": "pypi",
                        "affected_versions": "<2.32.0",
                        "fixed_version": "2.32.0",
                        "severity": "HIGH",
                    }
                ],
            },
            MonitoringCategory.REPO_BRANCH_DRIFT: {
                "branch": "main",
                "baseline_branch_protected": True,
                "current_branch_protected": False,
                "expected_head_sha": "a" * 40,
                "current_head_sha": "b" * 40,
                "unapproved_direct_pushes": ["b" * 40],
                "unapproved_workflow_changes": [".github/workflows/deploy.yml"],
            },
            MonitoringCategory.API_SERVICE_UPTIME_SLA: {
                "status_code": 503,
                "uptime_pct": 98.4,
                "min_uptime_pct": 99.9,
                "p95_latency_ms": 920.0,
                "max_p95_latency_ms": 500.0,
                "error_rate": 0.08,
            },
            MonitoringCategory.RUNTIME_EXCEPTION_LOG_SPIKE: {
                "baseline_error_count": 2,
                "current_error_count": 25,
                "spike_multiplier": 3.0,
                "fatal_events": ["OOMKilled"],
                "sample_traces": ["Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghijk.lmnopqrstuv"],
            },
            MonitoringCategory.COMPLIANCE_POSTURE_DRIFT: {
                "baseline_controls": {"DPDP-SEC-01": "Pass", "DPDP-BREACH-01": "Upcoming"},
                "current_controls": {"DPDP-SEC-01": "Fail", "DPDP-BREACH-01": "Fail"},
            },
            MonitoringCategory.AGENT_BUDGET_ANOMALY: {
                "agent_id": "A08",
                "tokens_used": 95000,
                "baseline_tokens_avg": 10000,
                "cost_usd": 24.5,
                "budget_limit_usd": 15.0,
                "denied_tool_attempts": 2,
                "prompt_injection_flags": 1,
            },
        }
        assert set(category_fixtures.keys()) == ALL_MONITORING_CATEGORIES

        for cat, obs in category_fixtures.items():
            res = sentinel.run_check(
                db,
                principal=principal,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-full",
                category=cat,
                observation=obs,
            )
            assert res.evidence_state == EvidenceState.FAIL, f"{cat} should fail on drift fixture"
            assert len(res.routed_alerts) >= 1
            assert len(res.observations) >= 1
    finally:
        db.close()
        engine.dispose()


def test_alert_routing_deterministic_deduplication_and_quotas(tmp_path: Path):
    engine, Session = _make_db(tmp_path)
    try:
        db = Session()
        org_a, proj_a, principal_a = _setup_tenant(db, "quota-a")
        org_b, proj_b, principal_b = _setup_tenant(db, "quota-b")

        metrics = MonitoringMetricsRegistry()
        quota_mgr = MonitoringQuotaManager(
            MonitoringQuotaPolicy(
                max_concurrent_checks=2,
                max_checks_per_hour=20,
                max_cost_units_per_day=5.0,
                max_alerts_per_hour=10,
            ),
            metrics=metrics,
        )
        router = AlertRouter(dedupe_window_seconds=3600, metrics=metrics, quota_manager=quota_mgr)
        sentinel = SentinelMonitor(quota_manager=quota_mgr, alert_router=router, metrics=metrics)

        for org, proj, princ in ((org_a, proj_a, principal_a), (org_b, proj_b, principal_b)):
            sentinel.enrollment_store.enroll_target(
                db,
                principal=princ,
                organization_id=org.id,
                project_id=proj.id,
                target_id="t-api",
                target_type="API",
                target_uri="https://api.example.test",
                ownership_verified=True,
                consent_granted=True,
                allowed_categories=[MonitoringCategory.API_SERVICE_UPTIME_SLA],
            )

        t0 = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        obs = {"status_code": 503}

        # Run 1 -> routes new alert
        r1 = sentinel.run_check(
            db,
            principal=principal_a,
            organization_id=org_a.id,
            project_id=proj_a.id,
            target_id="t-api",
            category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
            observation=obs,
            now=t0,
            now_ts=1000.0,
        )
        assert len(r1.routed_alerts) == 1
        assert r1.routed_alerts[0].deduped is False
        assert r1.routed_alerts[0].alert.occurrence_count == 1
        first_alert_id = r1.routed_alerts[0].alert.alert_id
        first_dedupe_key = r1.routed_alerts[0].alert.dedupe_key

        # Run 2 within dedupe window -> deduplicated, same alert_id & dedupe_key, occurrence_count == 2
        r2 = sentinel.run_check(
            db,
            principal=principal_a,
            organization_id=org_a.id,
            project_id=proj_a.id,
            target_id="t-api",
            category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
            observation=obs,
            now=t0 + timedelta(minutes=5),
            now_ts=1300.0,
        )
        assert r2.routed_alerts[0].deduped is True
        assert r2.routed_alerts[0].alert.alert_id == first_alert_id
        assert r2.routed_alerts[0].alert.dedupe_key == first_dedupe_key
        assert r2.routed_alerts[0].alert.occurrence_count == 2
        # Only 1 delivery wave occurred (for r1, not r2)
        assert len(router.delivered_events(organization_id=org_a.id)) == len(r1.routed_alerts[0].dispatched_channels)

        # Tenant B gets its own separate dedupe key & alert despite identical target_id/URL
        rb = sentinel.run_check(
            db,
            principal=principal_b,
            organization_id=org_b.id,
            project_id=proj_b.id,
            target_id="t-api",
            category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
            observation=obs,
            now=t0,
            now_ts=1000.0,
        )
        assert rb.routed_alerts[0].deduped is False
        assert rb.routed_alerts[0].alert.dedupe_key != first_dedupe_key

        # Exhaust Tenant A's daily cost budget (5.0 units @ 1.0 unit/check -> 3 more checks allowed, 6th fails)
        for idx in range(3):
            sentinel.run_check(
                db,
                principal=principal_a,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-api",
                category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
                observation={"status_code": 200},
                now=t0 + timedelta(minutes=10 + idx),
                now_ts=1600.0 + idx,
            )
        with pytest.raises(MonitoringQuotaExceededError, match="daily monitoring cost budget"):
            sentinel.run_check(
                db,
                principal=principal_a,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-api",
                category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
                observation={"status_code": 200},
                now=t0 + timedelta(minutes=20),
                now_ts=2000.0,
            )

        # Tenant B is unaffected by Tenant A's quota exhaustion
        rb2 = sentinel.run_check(
            db,
            principal=principal_b,
            organization_id=org_b.id,
            project_id=proj_b.id,
            target_id="t-api",
            category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
            observation={"status_code": 200},
            now=t0 + timedelta(minutes=20),
            now_ts=2000.0,
        )
        assert rb2.evidence_state == EvidenceState.PASS
    finally:
        db.close()
        engine.dispose()


def test_reappearance_reopens_verified_fixed_finding_and_telemetry_redacts_secrets(tmp_path: Path):
    engine, Session = _make_db(tmp_path)
    try:
        db = Session()
        org, proj, principal = _setup_tenant(db, "reappear")
        sentinel = SentinelMonitor()

        raw_secrets = [
            "ghp_SentinelSecretTokenValue1234567890ABCDEF",
            "AKIAIOSFODNN7SENTINEL",
            "sk_live_SentinelStripeSecret9876543210",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SentinelSignature12345",
        ]

        sentinel.enrollment_store.enroll_target(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="repo-payments",
            asset_id="repo-payments",
            target_type="REPOSITORY",
            target_uri="repo://payments/backend",
            ownership_verified=True,
            consent_granted=True,
            allowed_categories=[
                MonitoringCategory.DEPENDENCY_CVE_ADVISORY,
                MonitoringCategory.RUNTIME_EXCEPTION_LOG_SPIKE,
            ],
            metadata={"owner_note": f"token={raw_secrets[0]}"},
        )

        # Previously Verified fixed finding
        fp = sha256_hex("CVE-2026-4444|repo-payments|sbom://pypi/urllib3")
        fixed_finding = _make_verified_fixed_finding(
            organization_id=org.id,
            project_id=proj.id,
            asset_id="repo-payments",
            canonical_rule_id="CVE-2026-4444",
            location=FindingLocation(file_path="sbom://pypi/urllib3"),
            fingerprint=fp,
        )
        # Normal transition() still blocks direct transition out of Verified fixed
        with pytest.raises(IllegalLifecycleTransitionError):
            FindingLifecycleMachine.transition(
                fixed_finding, FindingLifecycleState.INVESTIGATING, actor_id="eng-2"
            )

        sentinel.register_finding(fixed_finding)

        # Reappearance observed in continuous monitoring
        res = sentinel.run_check(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="repo-payments",
            category=MonitoringCategory.DEPENDENCY_CVE_ADVISORY,
            observation={
                "dependencies": [{"name": "urllib3", "version": "1.26.15", "ecosystem": "pypi"}],
                "advisories": [
                    {
                        "cve_id": "CVE-2026-4444",
                        "package": "urllib3",
                        "ecosystem": "pypi",
                        "affected_versions": "<2.2.0",
                        "fixed_version": "2.2.0",
                        "severity": "CRITICAL",
                        "summary": f"Regression with leaked token {raw_secrets[1]} and key {raw_secrets[2]}",
                    }
                ],
            },
        )
        assert len(res.reopened_findings) == 1
        reopened = res.reopened_findings[0]
        assert reopened.finding_id == fixed_finding.finding_id
        assert reopened.validation_state == FindingLifecycleState.STILL_VULNERABLE
        assert reopened.evidence_state == EvidenceState.FAIL
        assert reopened.severity == Severity.HIGH  # Original severity preserved independently
        assert len(reopened.evidence_references) == 3  # Prior 2 + 1 new monitoring evidence ref
        assert res.transition_events[0].from_state == FindingLifecycleState.VERIFIED_FIXED
        assert res.transition_events[0].to_state == FindingLifecycleState.STILL_VULNERABLE
        assert res.verification_records[0].is_ai_assertion is False
        assert res.routed_alerts[0].alert.reopened_finding_id == fixed_finding.finding_id

        # Also check runtime log spike with raw JWT secret in trace & label export
        sentinel.run_check(
            db,
            principal=principal,
            organization_id=org.id,
            project_id=proj.id,
            target_id="repo-payments",
            category=MonitoringCategory.RUNTIME_EXCEPTION_LOG_SPIKE,
            observation={
                "baseline_error_count": 1,
                "current_error_count": 20,
                "sample_traces": [f"Bearer {raw_secrets[3]}"],
            },
        )

        prom_text = sentinel.metrics.export_prometheus()
        otel_metrics = sentinel.metrics.export_otel_metrics()
        otel_spans = sentinel.metrics.export_otel_spans()
        ndjson_alerts = sentinel.exporter.export_ndjson()

        assert "securescan_monitoring_checks_total" in prom_text
        assert "securescan_monitoring_reappearances_total" in prom_text
        assert "securescan_monitoring_check_duration_seconds_bucket" in prom_text
        assert otel_metrics["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        assert len(otel_spans) >= 2
        assert "[REDACTED:" in ndjson_alerts

        for secret in raw_secrets:
            assert_no_raw_secret(prom_text, secret)
            assert_no_raw_secret(otel_metrics, secret)
            assert_no_raw_secret(otel_spans, secret)
            assert_no_raw_secret(ndjson_alerts, secret)
            assert_no_raw_secret(res.model_dump(mode="json"), secret)
    finally:
        db.close()
        engine.dispose()
