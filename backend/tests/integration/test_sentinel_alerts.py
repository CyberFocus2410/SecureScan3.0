"""Integration tests for Sentinel continuous monitoring, RBAC isolation, scheduler, alerts, and DB reappearance (WO-14)."""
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
    sha256_hex,
)
from app.models.evidence import CanonicalFindingModel, FindingHistoryModel
from app.monitoring import (
    AlertRouteRule,
    AlertRouter,
    MonitoringCategory,
    MonitoringMetricsRegistry,
    MonitoringQuotaExceededError,
    MonitoringQuotaManager,
    MonitoringQuotaPolicy,
    SentinelMonitor,
    TargetNotEnrolledError,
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


def _make_sqlite_session_factory(db_path: Path):
    engine = create_engine(
        "sqlite:///" + db_path.as_posix(),
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _persist_verified_fixed_finding_to_db(db, *, org_id: str, proj_id: str, asset_id: str) -> tuple[CanonicalFinding, str]:
    ev_val = EvidenceReference(
        evidence_id="ev-val-1",
        storage_uri="file:///evidence/ev-val-1.enc",
        artifact_digest_sha256=sha256_hex("ev-val-1"),
        tier=EvidenceTier.E1_SOURCE_CODE,
        redacted_excerpt="initial",
    )
    ev_fix = EvidenceReference(
        evidence_id="ev-fix-1",
        storage_uri="file:///evidence/ev-fix-1.enc",
        artifact_digest_sha256=sha256_hex("ev-fix-1"),
        tier=EvidenceTier.E5_RUNTIME_TEST,
        redacted_excerpt="fixed",
    )
    fp = sha256_hex(f"CWE-298|{asset_id}|https://portal.tenant-a.test")
    prov = FindingProvenance(
        engine_id="domain_transport",
        tool_version="1.0.0",
        repo_revision="deadbeef",
        environment="production",
        scope="tls",
        digest=sha256_hex("tls-prov"),
        validation_method="tls_probe",
    )
    f0 = CanonicalFinding(
        organization_id=org_id,
        project_id=proj_id,
        scan_id="scan-initial",
        asset_id=asset_id,
        category="crypto",
        title="TLS certificate expired",
        description="Certificate expired on portal",
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        evidence_state=EvidenceState.FAIL,
        engine_id="domain_transport",
        engine_version="1.0.0",
        rule_id="dast-tls-certificate-expired",
        canonical_rule_id="CWE-298",
        location=FindingLocation(endpoint="https://portal.tenant-a.test"),
        provenance=prov,
        authorization=AuthorizationMetadata(organization_id=org_id, project_id=proj_id),
        fingerprint=fp,
    )
    f1, e1 = FindingLifecycleMachine.transition(f0, FindingLifecycleState.INVESTIGATING, actor_id="sec-1")
    f2, e2 = FindingLifecycleMachine.transition(f1, FindingLifecycleState.CORROBORATED, actor_id="sec-1")
    f3, e3 = FindingLifecycleMachine.transition(
        f2, FindingLifecycleState.VALIDATED, actor_id="sec-1", new_evidence_references=[ev_val]
    )
    f4, e4 = FindingLifecycleMachine.transition(
        f3, FindingLifecycleState.PATCH_PROPOSED, actor_id="dev-1", patch_ref="ops#88"
    )
    f5, e5 = FindingLifecycleMachine.transition(f4, FindingLifecycleState.RETESTING, actor_id="runner-1")
    f6, e6 = FindingLifecycleMachine.transition(
        f5, FindingLifecycleState.VERIFIED_FIXED, actor_id="sec-2", new_evidence_references=[ev_fix]
    )

    db.add(
        CanonicalFindingModel(
            id=f6.finding_id,
            organization_id=org_id,
            project_id=proj_id,
            scan_id=f6.scan_id,
            asset_id=f6.asset_id,
            fingerprint=f6.fingerprint,
            canonical_rule_id=f6.canonical_rule_id,
            rule_id=f6.rule_id,
            category=f6.category,
            title=f6.title,
            description=f6.description,
            severity=f6.severity.value,
            confidence=f6.confidence.value,
            evidence_state=f6.evidence_state.value,
            validation_state=f6.validation_state.value,
            engine_id=f6.engine_id,
            engine_version=f6.engine_version,
            location_json=f6.location.model_dump(mode="json"),
            evidence_references_json=[r.model_dump(mode="json") for r in f6.evidence_references],
            related_findings_json=f6.related_findings,
            contradictory_evidence_json=[],
            compliance_controls_json=f6.compliance_controls,
            verification_status_json=f6.verification_status.model_dump(mode="json"),
            remediation_status_json=f6.remediation_status.model_dump(mode="json"),
            provenance_json=f6.provenance.model_dump(mode="json"),
            authorization_json=f6.authorization.model_dump(mode="json"),
            retention_json=f6.retention.model_dump(mode="json"),
            raw_artifact_digest=sha256_hex("raw-tls"),
        )
    )
    for ev in (e1, e2, e3, e4, e5, e6):
        db.add(
            FindingHistoryModel(
                id=ev.event_id,
                finding_id=ev.finding_id,
                organization_id=org_id,
                project_id=proj_id,
                from_state=ev.from_state.value,
                to_state=ev.to_state.value,
                actor_id=ev.actor_id,
                reason=ev.reason,
                evidence_references_json=[r.model_dump(mode="json") for r in ev.evidence_references],
            )
        )
    db.commit()
    return f6, fp


def test_end_to_end_sentinel_scheduler_rbac_dedupe_db_reappearance_and_metrics(tmp_path: Path):
    engine, Session = _make_sqlite_session_factory(tmp_path / "sentinel_e2e.db")
    try:
        db = Session()
        user_a_owner = create_user(db, display_name="Org A Owner")
        user_a_viewer = create_user(db, display_name="Org A Viewer")
        user_b_owner = create_user(db, display_name="Org B Owner")

        org_a = create_organization(db, name="Tenant A", slug="tenant-a", created_by_user_id=user_a_owner.id)
        proj_a = create_project(db, organization_id=org_a.id, name="Portal A", slug="portal-a")
        add_organization_membership(db, organization_id=org_a.id, user_id=user_a_owner.id, role_key=RoleKey.ORG_OWNER.value)
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=user_a_owner.id, role_key=RoleKey.ORG_OWNER.value)
        add_organization_membership(db, organization_id=org_a.id, user_id=user_a_viewer.id, role_key=RoleKey.VIEWER.value)
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=user_a_viewer.id, role_key=RoleKey.VIEWER.value)

        org_b = create_organization(db, name="Tenant B", slug="tenant-b", created_by_user_id=user_b_owner.id)
        proj_b = create_project(db, organization_id=org_b.id, name="Portal B", slug="portal-b")
        add_organization_membership(db, organization_id=org_b.id, user_id=user_b_owner.id, role_key=RoleKey.ORG_OWNER.value)
        add_project_membership(db, organization_id=org_b.id, project_id=proj_b.id, user_id=user_b_owner.id, role_key=RoleKey.ORG_OWNER.value)
        db.commit()

        princ_a_owner = AuthenticatedPrincipal(user_id=user_a_owner.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        princ_a_viewer = AuthenticatedPrincipal(user_id=user_a_viewer.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        princ_b_owner = AuthenticatedPrincipal(user_id=user_b_owner.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)

        # Persist a Verified fixed TLS finding in Tenant A's DB
        fixed_finding, _ = _persist_verified_fixed_finding_to_db(
            db, org_id=org_a.id, proj_id=proj_a.id, asset_id="portal-a"
        )

        delivered_sink: list[tuple[str, str]] = []
        metrics = MonitoringMetricsRegistry()
        quota_mgr = MonitoringQuotaManager(
            MonitoringQuotaPolicy(
                max_concurrent_checks=4,
                max_checks_per_hour=20,
                max_cost_units_per_day=15.0,
                max_alerts_per_hour=25,
            ),
            metrics=metrics,
        )
        router = AlertRouter(
            routes=[
                AlertRouteRule(name="crit-pd", min_severity=Severity.CRITICAL, channels=("pagerduty", "siem")),
                AlertRouteRule(name="all-siem", min_severity=Severity.INFO, channels=("siem",)),
            ],
            dedupe_window_seconds=3600,
            metrics=metrics,
            quota_manager=quota_mgr,
            channel_sink=lambda ch, alert: delivered_sink.append((ch, alert.alert_id)),
        )
        sentinel = SentinelMonitor(metrics=metrics, quota_manager=quota_mgr, alert_router=router)

        # Viewer lacks PROJECT_ADMIN -> cannot enroll target
        with pytest.raises(AuthorizationDeniedError):
            sentinel.enrollment_store.enroll_target(
                db,
                principal=princ_a_viewer,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-portal-a",
                asset_id="portal-a",
                target_type="WEBSITE",
                target_uri="https://portal.tenant-a.test",
                ownership_verified=True,
                consent_granted=True,
                allowed_categories=[
                    MonitoringCategory.TLS_CERT_EXPIRY,
                    MonitoringCategory.DNS_HEADER_DRIFT,
                ],
            )

        # Org A Owner enrolls target
        enrolled = sentinel.enrollment_store.enroll_target(
            db,
            principal=princ_a_owner,
            organization_id=org_a.id,
            project_id=proj_a.id,
            target_id="t-portal-a",
            asset_id="portal-a",
            target_type="WEBSITE",
            target_uri="https://portal.tenant-a.test",
            ownership_verified=True,
            consent_granted=True,
            allowed_categories=[
                MonitoringCategory.TLS_CERT_EXPIRY,
                MonitoringCategory.DNS_HEADER_DRIFT,
            ],
        )
        assert enrolled.ownership_verified is True

        # Cross-tenant isolation: Org B Owner cannot read, schedule, or run checks on Org A's target
        with pytest.raises(AuthorizationDeniedError):
            sentinel.enrollment_store.get_target(
                db,
                principal=princ_b_owner,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-portal-a",
            )
        with pytest.raises(AuthorizationDeniedError):
            sentinel.run_check(
                db,
                principal=princ_b_owner,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-portal-a",
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                observation={"days_remaining": -1},
            )
        # Org B querying Org B's scope for t-portal-a fails cleanly (no cross-tenant target leak)
        with pytest.raises(TargetNotEnrolledError):
            sentinel.enrollment_store.get_target(
                db,
                principal=princ_b_owner,
                organization_id=org_b.id,
                project_id=proj_b.id,
                target_id="t-portal-a",
            )

        # Register schedules for TLS and DNS/header monitoring
        t_start = datetime(2026, 12, 7, 13, 0, tzinfo=timezone.utc)
        sched_tls = sentinel.scheduler.register_schedule(
            db,
            principal=princ_a_owner,
            organization_id=org_a.id,
            project_id=proj_a.id,
            target_id="t-portal-a",
            category=MonitoringCategory.TLS_CERT_EXPIRY,
            interval_seconds=300,
            start_at=t_start,
        )
        sched_dns = sentinel.scheduler.register_schedule(
            db,
            principal=princ_a_owner,
            organization_id=org_a.id,
            project_id=proj_a.id,
            target_id="t-portal-a",
            category=MonitoringCategory.DNS_HEADER_DRIFT,
            interval_seconds=300,
            start_at=t_start,
        )
        assert sched_tls.schedule_id != sched_dns.schedule_id

        raw_leak = "sk-proj-" + "SentinelIntegrationSecretValue1234567890"
        obs_run_1 = {
            ("t-portal-a", MonitoringCategory.TLS_CERT_EXPIRY): {
                "days_remaining": -2,
                "tls_version": "TLSv1.2",
            },
            ("t-portal-a", MonitoringCategory.DNS_HEADER_DRIFT): {
                "baseline_headers": {
                    "Strict-Transport-Security": "max-age=31536000",
                    "X-Frame-Options": "DENY",
                },
                "current_headers": {
                    "X-Frame-Options": "DENY",
                    "X-Debug-Auth": f"password={raw_leak}",
                },
                "baseline_dns": {"TXT": ["v=spf1 -all"]},
                "current_dns": {"TXT": ["v=spf1 -all"]},
            },
        }

        # Execute scheduled run #1 -> triggers alerts & reopens Verified fixed TLS finding in DB
        res_1 = sentinel.run_due_schedules(
            db,
            principal=princ_a_owner,
            organization_id=org_a.id,
            project_id=proj_a.id,
            observations_by_target_category=obs_run_1,
            now=t_start,
            now_ts=10_000.0,
        )
        db.commit()
        assert len(res_1) == 2
        tls_res = next(r for r in res_1 if r.category == MonitoringCategory.TLS_CERT_EXPIRY)
        assert tls_res.evidence_state == EvidenceState.FAIL
        assert len(tls_res.reopened_findings) == 1
        assert tls_res.routed_alerts[0].alert.reopened_finding_id == fixed_finding.finding_id

        # Verify DB state: CanonicalFindingModel reopened, historical FindingHistoryModel preserved + 1 new row
        db_finding = db.get(CanonicalFindingModel, fixed_finding.finding_id)
        assert db_finding is not None
        assert db_finding.validation_state == FindingLifecycleState.STILL_VULNERABLE.value
        assert db_finding.evidence_state == EvidenceState.FAIL.value

        history_rows = (
            db.query(FindingHistoryModel)
            .filter(FindingHistoryModel.finding_id == fixed_finding.finding_id)
            .order_by(FindingHistoryModel.occurred_at.asc())
            .all()
        )
        assert len(history_rows) == 7  # 6 prior transitions preserved + 1 Sentinel reopen transition
        assert history_rows[-1].from_state == FindingLifecycleState.VERIFIED_FIXED.value
        assert history_rows[-1].to_state == FindingLifecycleState.STILL_VULNERABLE.value

        deliveries_after_run1 = len(delivered_sink)
        assert deliveries_after_run1 >= 3  # pagerduty + siem for critical TLS, siem for HSTS removal

        # Execute scheduled run #2 5 minutes later with identical drift -> deduplicated, no new sink deliveries
        t_run2 = t_start + timedelta(minutes=5)
        res_2 = sentinel.run_due_schedules(
            db,
            principal=princ_a_owner,
            organization_id=org_a.id,
            project_id=proj_a.id,
            observations_by_target_category=obs_run_1,
            now=t_run2,
            now_ts=10_300.0,
        )
        assert len(res_2) == 2
        for r in res_2:
            for ra in r.routed_alerts:
                assert ra.deduped is True
                assert ra.alert.occurrence_count == 2
        assert len(delivered_sink) == deliveries_after_run1

        # Verify Prometheus, OTel, and NDJSON exports contain real metrics & zero secret leaks
        prom = metrics.export_prometheus()
        otel = metrics.export_otel_metrics()
        ndjson = sentinel.exporter.export_ndjson()
        assert f'organization_id="{org_a.id}"' in prom
        assert "securescan_monitoring_alerts_total" in prom
        assert "securescan_monitoring_cost_units_total" in prom
        assert otel["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        assert_no_raw_secret(prom, raw_leak)
        assert_no_raw_secret(otel, raw_leak)
        assert_no_raw_secret(ndjson, raw_leak)

        # Quota enforcement after repeated checks: daily cost limit is 15.0 (used 2.5 * 2 = 5.0 so far)
        for i in range(4):
            sentinel.run_check(
                db,
                principal=princ_a_owner,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-portal-a",
                category=MonitoringCategory.DNS_HEADER_DRIFT,
                observation={"current_headers": {"X-Frame-Options": "DENY"}, "current_dns": {"TXT": ["v=spf1 -all"]}},
                now=t_run2 + timedelta(minutes=i + 1),
                now_ts=10_400.0 + i,
            )
        # Used 5.0 + 4 * 1.5 = 11.0; 2 more * 1.5 = 14.0; next 1.5 exceeds 15.0
        for i in range(2):
            sentinel.run_check(
                db,
                principal=princ_a_owner,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-portal-a",
                category=MonitoringCategory.DNS_HEADER_DRIFT,
                observation={"current_headers": {"X-Frame-Options": "DENY"}, "current_dns": {"TXT": ["v=spf1 -all"]}},
                now=t_run2 + timedelta(minutes=10 + i),
                now_ts=10_500.0 + i,
            )
        with pytest.raises(MonitoringQuotaExceededError):
            sentinel.run_check(
                db,
                principal=princ_a_owner,
                organization_id=org_a.id,
                project_id=proj_a.id,
                target_id="t-portal-a",
                category=MonitoringCategory.DNS_HEADER_DRIFT,
                observation={"current_headers": {"X-Frame-Options": "DENY"}, "current_dns": {"TXT": ["v=spf1 -all"]}},
                now=t_run2 + timedelta(minutes=20),
                now_ts=10_600.0,
            )
    finally:
        db.close()
        engine.dispose()
