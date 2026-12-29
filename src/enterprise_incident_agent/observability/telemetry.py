"""Structured JSON logging, intent-vs-outcome telemetry, and OpenTelemetry tracing."""

from __future__ import annotations

import json
import logging
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from .pii import PIIRedactor

try:
    from opentelemetry import trace
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter
except ImportError:  # pragma: no cover - optional fallback if OTEL is unavailable
    trace = None  # type: ignore
    Resource = None  # type: ignore
    TracerProvider = None  # type: ignore
    BatchSpanProcessor = None  # type: ignore
    ConsoleSpanExporter = None  # type: ignore


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line Cloud Logging-compatible JSON with PII redaction."""

    def __init__(self, redactor: PIIRedactor | None = None) -> None:
        super().__init__()
        self.redactor = redactor or PIIRedactor()

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": self.redactor.redact_text(record.getMessage()),
        }
        extra_fields = getattr(record, "structured_data", None)
        if isinstance(extra_fields, dict):
            payload.update(self.redactor.redact_payload(extra_fields))
        return json.dumps(payload, default=str)


def configure_observability(
    service_name: str = "enterprise-incident-agent",
    exporter_type: str = "console",
) -> tuple[logging.Logger, Any]:
    """Initialize structured JSON logging and OpenTelemetry distributed tracing.

    Args:
        service_name: Logical service name attached to OTEL Resource attributes.
        exporter_type: 'gcp' for Cloud Trace exporter, or 'console'/'noop' for local dev.

    Returns:
        Tuple of (configured JSON logger, OpenTelemetry tracer).
    """
    redactor = PIIRedactor()
    logger = logging.getLogger(service_name)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredJsonFormatter(redactor=redactor))
        logger.addHandler(handler)

    tracer = None
    if trace is not None and TracerProvider is not None:
        provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
        if exporter_type == "gcp":
            try:
                from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter  # type: ignore

                provider.add_span_processor(BatchSpanProcessor(CloudTraceSpanExporter()))
            except Exception:
                provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))
        elif exporter_type == "console":
            provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))
        trace.set_tracer_provider(provider)
        tracer = trace.get_tracer(service_name)

    return logger, tracer


class IntentOutcomeTracker:
    """Captures declared agent/tool intent vs. observed outcome with OpenTelemetry spans."""

    def __init__(self, logger: logging.Logger, tracer: Any = None) -> None:
        self.logger = logger
        self.tracer = tracer
        self.redactor = PIIRedactor()
        self.records: list[dict[str, Any]] = []

    @contextmanager
    def track_step(
        self,
        span_name: str,
        agent_name: str,
        declared_intent: str,
        session_id: str = "default",
    ) -> Iterator[dict[str, Any]]:
        """Wrap an agent or tool step to log intent, outcome, latency, and trace span."""
        start = time.perf_counter()
        outcome_ctx: dict[str, Any] = {
            "observed_outcome": "UNKNOWN",
            "alignment_status": "PENDING",
            "details": {},
        }
        span_cm = (
            self.tracer.start_as_current_span(span_name)
            if self.tracer is not None
            else _NullSpanContext()
        )
        with span_cm as span:
            try:
                yield outcome_ctx
                if outcome_ctx["alignment_status"] == "PENDING":
                    outcome_ctx["alignment_status"] = "ALIGNED"
            except Exception as exc:
                outcome_ctx["observed_outcome"] = f"EXCEPTION: {type(exc).__name__}"
                outcome_ctx["alignment_status"] = "DRIFTED"
                raise
            finally:
                latency_ms = round((time.perf_counter() - start) * 1000, 2)
                record = self.redactor.redact_payload(
                    {
                        "event_type": "intent_vs_outcome",
                        "span_name": span_name,
                        "agent_name": agent_name,
                        "session_id": session_id,
                        "declared_intent": declared_intent,
                        "observed_outcome": outcome_ctx["observed_outcome"],
                        "alignment_status": outcome_ctx["alignment_status"],
                        "latency_ms": latency_ms,
                        "details": outcome_ctx["details"],
                    }
                )
                self.records.append(record)
                if span is not None and hasattr(span, "set_attribute"):
                    span.set_attribute("agent.name", agent_name)
                    span.set_attribute("agent.intent", record["declared_intent"])
                    span.set_attribute("agent.outcome", record["observed_outcome"])
                    span.set_attribute("agent.alignment", record["alignment_status"])
                    span.set_attribute("agent.latency_ms", latency_ms)
                self.logger.info(
                    "Step completed",
                    extra={"structured_data": record},
                )


class _NullSpanContext:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None
