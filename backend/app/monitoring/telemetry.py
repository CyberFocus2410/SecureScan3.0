"""OpenTelemetry/Prometheus-compatible metrics & structured alert exporter (WO-14).

All metric labels, trace attributes, and exported alert payloads are scrubbed at
the export boundary via `redact_evidence_text` / `redact_payload` so raw secrets
never leak into Prometheus scrape endpoints, OTLP payloads, or alert sinks.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import json
import threading
import time
from typing import Any, Sequence
from uuid import uuid4

from opentelemetry import metrics as otel_metrics
from opentelemetry import trace as otel_trace
from pydantic import BaseModel, ConfigDict, Field

from app.evidence.schemas import redact_evidence_text, redact_payload, sha256_hex, utc_now

_HISTOGRAM_BUCKETS: tuple[float, ...] = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


def _escape_prom_label(value: Any) -> str:
    redacted = redact_evidence_text(str(value if value is not None else ""))
    return redacted.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_prom_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    parts = [f'{k}="{_escape_prom_label(v)}"' for k, v in labels]
    return "{" + ",".join(parts) + "}"


def _sanitize_labels(labels: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    return tuple(
        sorted(
            (str(k), redact_evidence_text(str(v if v is not None else "")))
            for k, v in labels.items()
        )
    )


class ExportedAlertRecord(BaseModel):
    """Redacted, digest-verified structured alert export envelope."""

    model_config = ConfigDict(extra="forbid")

    export_id: str = Field(default_factory=lambda: f"exp-{uuid4().hex[:16]}")
    exported_at: datetime = Field(default_factory=utc_now)
    schema_version: str = "securescan.sentinel.alert.v1"
    alert: dict[str, Any]
    digest_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")


class MonitoringMetricsRegistry:
    """Thread-safe Prometheus + OpenTelemetry metrics & span collector for Sentinel."""

    def __init__(self, *, service_name: str = "securescan-sentinel") -> None:
        self.service_name = service_name
        self._lock = threading.Lock()
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(
            lambda: defaultdict(float)
        )
        self._gauges: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._histograms: dict[str, dict[tuple[tuple[str, str], ...], list[float]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self._spans: list[dict[str, Any]] = []

        self._metric_defs: dict[str, tuple[str, str, str]] = {
            "securescan_monitoring_checks_total": (
                "counter",
                "Total continuous monitoring checks executed.",
                "1",
            ),
            "securescan_monitoring_alerts_total": (
                "counter",
                "Total continuous monitoring alerts generated or deduplicated.",
                "1",
            ),
            "securescan_monitoring_reappearances_total": (
                "counter",
                "Total previously Verified fixed findings reopened by Sentinel.",
                "1",
            ),
            "securescan_monitoring_quota_rejections_total": (
                "counter",
                "Total monitoring operations rejected due to per-tenant quota or cost limits.",
                "1",
            ),
            "securescan_monitoring_unenrolled_refusals_total": (
                "counter",
                "Total monitoring attempts refused because target was unenrolled, unconsented, or out of scope.",
                "1",
            ),
            "securescan_monitoring_cost_units_total": (
                "counter",
                "Cumulative monitoring cost units consumed per tenant and category.",
                "units",
            ),
            "securescan_monitoring_active_targets": (
                "gauge",
                "Current number of active enrolled monitoring targets per tenant.",
                "1",
            ),
            "securescan_monitoring_check_duration_seconds": (
                "histogram",
                "Duration of continuous monitoring check evaluations in seconds.",
                "s",
            ),
        }

        # Optional OpenTelemetry API meter & tracer bridges (NoOp safe when SDK not installed)
        self._meter = otel_metrics.get_meter("securescan.monitoring")
        self._tracer = otel_trace.get_tracer("securescan.monitoring")
        self._otel_counters = {
            name: self._meter.create_counter(name, description=desc, unit=unit)
            for name, (mtype, desc, unit) in self._metric_defs.items()
            if mtype == "counter"
        }
        self._otel_duration_hist = self._meter.create_histogram(
            "securescan_monitoring_check_duration_seconds",
            description="Duration of continuous monitoring check evaluations in seconds.",
            unit="s",
        )

    def inc_counter(self, name: str, value: float = 1.0, **labels: Any) -> None:
        clean_labels = _sanitize_labels(labels)
        with self._lock:
            self._counters[name][clean_labels] += float(value)
        otel_counter = self._otel_counters.get(name)
        if otel_counter is not None:
            otel_counter.add(value, dict(clean_labels))

    def set_gauge(self, name: str, value: float, **labels: Any) -> None:
        clean_labels = _sanitize_labels(labels)
        with self._lock:
            self._gauges[name][clean_labels] = float(value)

    def observe_histogram(self, name: str, value: float, **labels: Any) -> None:
        clean_labels = _sanitize_labels(labels)
        val = max(0.0, float(value))
        with self._lock:
            self._histograms[name][clean_labels].append(val)
        if name == "securescan_monitoring_check_duration_seconds":
            self._otel_duration_hist.record(val, dict(clean_labels))

    def record_check(
        self,
        *,
        organization_id: str,
        category: str,
        outcome: str,
        duration_seconds: float,
        cost_units: float,
        active_targets: int | None = None,
    ) -> None:
        self.inc_counter(
            "securescan_monitoring_checks_total",
            1.0,
            organization_id=organization_id,
            category=category,
            outcome=outcome,
        )
        self.inc_counter(
            "securescan_monitoring_cost_units_total",
            cost_units,
            organization_id=organization_id,
            category=category,
        )
        self.observe_histogram(
            "securescan_monitoring_check_duration_seconds",
            duration_seconds,
            organization_id=organization_id,
            category=category,
        )
        if active_targets is not None:
            self.set_gauge(
                "securescan_monitoring_active_targets",
                float(active_targets),
                organization_id=organization_id,
            )

    def record_alert(
        self,
        *,
        organization_id: str,
        category: str,
        severity: str,
        deduped: bool,
    ) -> None:
        self.inc_counter(
            "securescan_monitoring_alerts_total",
            1.0,
            organization_id=organization_id,
            category=category,
            severity=severity,
            deduped="true" if deduped else "false",
        )

    def record_reappearance(self, *, organization_id: str, category: str) -> None:
        self.inc_counter(
            "securescan_monitoring_reappearances_total",
            1.0,
            organization_id=organization_id,
            category=category,
        )

    def record_quota_rejection(self, *, organization_id: str, quota_type: str) -> None:
        self.inc_counter(
            "securescan_monitoring_quota_rejections_total",
            1.0,
            organization_id=organization_id,
            quota_type=quota_type,
        )

    def record_unenrolled_refusal(self, *, organization_id: str, reason: str) -> None:
        self.inc_counter(
            "securescan_monitoring_unenrolled_refusals_total",
            1.0,
            organization_id=organization_id,
            reason=reason,
        )

    def record_span(
        self,
        *,
        name: str,
        organization_id: str,
        attributes: dict[str, Any] | None = None,
        status: str = "OK",
        duration_seconds: float = 0.0,
    ) -> dict[str, Any]:
        """Record an OpenTelemetry-compatible span with full secret redaction."""
        end_ns = time.time_ns()
        start_ns = max(0, end_ns - int(max(0.0, duration_seconds) * 1_000_000_000))
        safe_attrs = redact_payload(
            {
                "tenant.organization_id": organization_id,
                **(attributes or {}),
            }
        )
        with self._tracer.start_as_current_span(redact_evidence_text(name)):
            pass

        span_record = {
            "trace_id": uuid4().hex,
            "span_id": uuid4().hex[:16],
            "name": redact_evidence_text(name),
            "start_time_unix_nano": start_ns,
            "end_time_unix_nano": end_ns,
            "status": {"code": redact_evidence_text(status)},
            "attributes": safe_attrs,
        }
        with self._lock:
            self._spans.append(span_record)
        return span_record

    def export_prometheus(self) -> str:
        """Export all metrics in Prometheus text exposition format (0.0.4) with redaction."""
        lines: list[str] = []
        with self._lock:
            metric_names = sorted(
                set(self._metric_defs.keys())
                | set(self._counters.keys())
                | set(self._gauges.keys())
                | set(self._histograms.keys())
            )
            for name in metric_names:
                mtype, help_text, _ = self._metric_defs.get(
                    name, ("gauge", f"Metric {name}", "1")
                )
                lines.append(f"# HELP {name} {redact_evidence_text(help_text)}")
                lines.append(f"# TYPE {name} {mtype}")

                if mtype == "counter":
                    series = self._counters.get(name, {})
                    for lbls in sorted(series.keys()):
                        lines.append(f"{name}{_format_prom_labels(lbls)} {series[lbls]}")
                elif mtype == "gauge":
                    series = self._gauges.get(name, {})
                    for lbls in sorted(series.keys()):
                        lines.append(f"{name}{_format_prom_labels(lbls)} {series[lbls]}")
                elif mtype == "histogram":
                    series = self._histograms.get(name, {})
                    for lbls in sorted(series.keys()):
                        observations = series[lbls]
                        total_count = len(observations)
                        total_sum = sum(observations)
                        for bound in _HISTOGRAM_BUCKETS:
                            cnt = sum(1 for v in observations if v <= bound)
                            b_lbls = tuple(sorted([*lbls, ("le", str(bound))]))
                            lines.append(f"{name}_bucket{_format_prom_labels(b_lbls)} {cnt}")
                        inf_lbls = tuple(sorted([*lbls, ("le", "+Inf")]))
                        lines.append(f"{name}_bucket{_format_prom_labels(inf_lbls)} {total_count}")
                        lines.append(f"{name}_sum{_format_prom_labels(lbls)} {total_sum:.6f}")
                        lines.append(f"{name}_count{_format_prom_labels(lbls)} {total_count}")

        return redact_evidence_text("\n".join(lines) + "\n")

    def export_otel_metrics(self) -> dict[str, Any]:
        """Export metrics as an OTLP/OpenTelemetry-compatible JSON structure."""
        now_ns = time.time_ns()
        otel_metrics_list: list[dict[str, Any]] = []
        with self._lock:
            for name, series in sorted(self._counters.items()):
                _, desc, unit = self._metric_defs.get(name, ("counter", name, "1"))
                otel_metrics_list.append(
                    {
                        "name": name,
                        "description": redact_evidence_text(desc),
                        "unit": unit,
                        "sum": {
                            "aggregationTemporality": "CUMULATIVE",
                            "isMonotonic": True,
                            "dataPoints": [
                                {
                                    "attributes": redact_payload(dict(lbls)),
                                    "timeUnixNano": now_ns,
                                    "asDouble": val,
                                }
                                for lbls, val in sorted(series.items())
                            ],
                        },
                    }
                )
            for name, series in sorted(self._gauges.items()):
                _, desc, unit = self._metric_defs.get(name, ("gauge", name, "1"))
                otel_metrics_list.append(
                    {
                        "name": name,
                        "description": redact_evidence_text(desc),
                        "unit": unit,
                        "gauge": {
                            "dataPoints": [
                                {
                                    "attributes": redact_payload(dict(lbls)),
                                    "timeUnixNano": now_ns,
                                    "asDouble": val,
                                }
                                for lbls, val in sorted(series.items())
                            ]
                        },
                    }
                )
            for name, series in sorted(self._histograms.items()):
                _, desc, unit = self._metric_defs.get(name, ("histogram", name, "s"))
                otel_metrics_list.append(
                    {
                        "name": name,
                        "description": redact_evidence_text(desc),
                        "unit": unit,
                        "histogram": {
                            "aggregationTemporality": "CUMULATIVE",
                            "dataPoints": [
                                {
                                    "attributes": redact_payload(dict(lbls)),
                                    "timeUnixNano": now_ns,
                                    "count": len(vals),
                                    "sum": sum(vals),
                                    "explicitBounds": list(_HISTOGRAM_BUCKETS),
                                    "bucketCounts": [
                                        sum(1 for v in vals if v <= b)
                                        for b in _HISTOGRAM_BUCKETS
                                    ]
                                    + [sum(1 for v in vals if v > _HISTOGRAM_BUCKETS[-1])],
                                }
                                for lbls, vals in sorted(series.items())
                            ],
                        },
                    }
                )

        return redact_payload(
            {
                "resourceMetrics": [
                    {
                        "resource": {
                            "attributes": {
                                "service.name": self.service_name,
                                "service.subsystem": "sentinel",
                            }
                        },
                        "scopeMetrics": [
                            {
                                "scope": {"name": "securescan.monitoring", "version": "3.0.0"},
                                "metrics": otel_metrics_list,
                            }
                        ],
                    }
                ]
            }
        )

    def export_otel_spans(self) -> list[dict[str, Any]]:
        """Return redacted copy of recorded OpenTelemetry-compatible trace spans."""
        with self._lock:
            return redact_payload(list(self._spans))


class StructuredAlertExporter:
    """Exports Sentinel alerts in structured JSON/NDJSON/Alertmanager formats with redaction."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._exports: list[ExportedAlertRecord] = []

    def export_alert(self, alert: Any) -> ExportedAlertRecord:
        """Redact and serialize an alert model or dict into a digest-verified export record."""
        raw_dict = alert.model_dump(mode="json") if hasattr(alert, "model_dump") else dict(alert)
        sanitized = redact_payload(raw_dict)
        canonical = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), default=str)
        digest = sha256_hex(canonical)
        record = ExportedAlertRecord(alert=sanitized, digest_sha256=digest)
        with self._lock:
            self._exports.append(record)
        return record

    def export_ndjson(self, records: Sequence[ExportedAlertRecord] | None = None) -> str:
        items = list(records) if records is not None else self.list_exports()
        lines = [
            json.dumps(r.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
            for r in items
        ]
        return redact_evidence_text("\n".join(lines) + ("\n" if lines else ""))

    def list_exports(self, *, organization_id: str | None = None) -> list[ExportedAlertRecord]:
        with self._lock:
            items = list(self._exports)
        if organization_id is not None:
            items = [
                r for r in items if r.alert.get("organization_id") == organization_id
            ]
        return items
