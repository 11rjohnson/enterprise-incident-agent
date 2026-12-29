"""Enterprise SRE tools with descriptive names, docstrings, JSON schemas, and guided recovery."""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from enterprise_incident_agent.observability.pii import PIIRedactor
from enterprise_incident_agent.tools.schemas import (
    ExecuteMitigationInput,
    IncidentTicketInput,
    RemediationApprovalInput,
    RunbookQueryInput,
    ServiceSLOLookupInput,
    ToolResponse,
)

# Synthetic service telemetry catalog (100% fictional Acme Cloud Retail services).
_SYNTHETIC_SERVICES: dict[str, dict[str, Any]] = {
    "checkout-api": {
        "slo_target_pct": 99.95,
        "current_availability_pct": 98.42,
        "p99_latency_ms": 1480,
        "error_rate_pct": 1.58,
        "recent_deploy": "v2.14.0-canary (18 mins ago)",
        "status": "DEGRADED",
    },
    "inventory-db": {
        "slo_target_pct": 99.99,
        "current_availability_pct": 99.99,
        "p99_latency_ms": 18,
        "error_rate_pct": 0.01,
        "recent_deploy": "none",
        "status": "HEALTHY",
    },
    "payment-gateway": {
        "slo_target_pct": 99.99,
        "current_availability_pct": 99.10,
        "p99_latency_ms": 920,
        "error_rate_pct": 0.90,
        "recent_deploy": "v4.3.2 (2 hours ago)",
        "status": "WARNING",
    },
}

_SYNTHETIC_RUNBOOKS: dict[str, dict[str, Any]] = {
    "checkout-api": {
        "runbook_id": "RB-CHECKOUT-01",
        "steps": [
            "Verify whether error rate spiked after a canary rollout.",
            "Check downstream dependency health for inventory-db and payment-gateway.",
            "If canary correlation is confirmed, request HITL approval for `rollback_canary`.",
        ],
        "escalation_channel": "#sre-checkout-oncall",
    },
    "payment-gateway": {
        "runbook_id": "RB-PAYMENTS-02",
        "steps": [
            "Inspect regional gateway latency and TLS handshake error rate.",
            "Request HITL approval for `shift_traffic_regional` to healthy secondary region.",
        ],
        "escalation_channel": "#sre-payments-oncall",
    },
    "inventory-db": {
        "runbook_id": "RB-INVENTORY-03",
        "steps": [
            "Check read-replica lag and connection pool saturation.",
            "Request HITL approval for `scale_replicas` if CPU exceeds 80%.",
        ],
        "escalation_channel": "#sre-data-oncall",
    },
}

_TICKET_STORE: dict[str, dict[str, Any]] = {}
_APPROVAL_STORE: dict[str, dict[str, Any]] = {}
_REDACTOR = PIIRedactor()


def lookup_service_slo_status(service_name: str, region: str = "us-central1") -> dict[str, Any]:
    """Retrieve live synthetic SLO availability, latency, and deploy telemetry for a service.

    Call this tool first during incident triage to verify whether a service is breaching its SLO.

    Args:
        service_name: Logical service name (e.g., 'checkout-api', 'inventory-db', 'payment-gateway').
        region: Target cloud region (default: 'us-central1').

    Returns:
        Structured ToolResponse JSON dict with status, telemetry data, or guided recovery hint.
    """
    try:
        parsed = ServiceSLOLookupInput(service_name=service_name, region=region)
    except Exception as exc:
        return ToolResponse(
            status="ERROR",
            error_code="INVALID_INPUT",
            recovery_hint=f"Provide a valid service_name and region. Validation detail: {exc}",
        ).model_dump()

    key = parsed.service_name.lower().strip()
    if key not in _SYNTHETIC_SERVICES:
        valid = ", ".join(sorted(_SYNTHETIC_SERVICES.keys()))
        return ToolResponse(
            status="ERROR",
            error_code="UNKNOWN_SERVICE",
            recovery_hint=(
                f"Service '{parsed.service_name}' was not found. "
                f"Retry with one of the registered services: {valid}."
            ),
        ).model_dump()

    return ToolResponse(
        status="SUCCESS",
        data={"service_name": key, "region": parsed.region, **_SYNTHETIC_SERVICES[key]},
    ).model_dump()


def fetch_runbook_guidance(service_name: str, symptom: str) -> dict[str, Any]:
    """Fetch SRE runbook steps and escalation guidance for a service and failure symptom.

    Args:
        service_name: Service name to query runbooks for.
        symptom: Brief symptom description (e.g., '5xx_spike', 'high_latency').

    Returns:
        Structured ToolResponse JSON dict containing runbook_id, ordered steps, or recovery hint.
    """
    try:
        parsed = RunbookQueryInput(service_name=service_name, symptom=symptom)
    except Exception as exc:
        return ToolResponse(
            status="ERROR",
            error_code="INVALID_INPUT",
            recovery_hint=f"Provide both service_name and symptom strings. Detail: {exc}",
        ).model_dump()

    key = parsed.service_name.lower().strip()
    if key not in _SYNTHETIC_RUNBOOKS:
        valid = ", ".join(sorted(_SYNTHETIC_RUNBOOKS.keys()))
        return ToolResponse(
            status="ERROR",
            error_code="RUNBOOK_NOT_FOUND",
            recovery_hint=f"No runbook indexed for '{key}'. Try one of: {valid}.",
        ).model_dump()

    return ToolResponse(
        status="SUCCESS",
        data={"service_name": key, "symptom": parsed.symptom, **_SYNTHETIC_RUNBOOKS[key]},
    ).model_dump()


def create_incident_ticket(
    service_name: str,
    severity: str,
    title: str,
    summary: str,
) -> dict[str, Any]:
    """Create a redacted incident tracking ticket for confirmed service degradation.

    Args:
        service_name: Impacted service identifier.
        severity: Incident severity ('SEV1', 'SEV2', 'SEV3', or 'SEV4').
        title: Concise incident headline (5-160 chars).
        summary: Grounded technical summary (automatically scrubbed for PII).

    Returns:
        Structured ToolResponse JSON dict with the created ticket_id or guided recovery hint.
    """
    try:
        parsed = IncidentTicketInput(
            service_name=service_name,
            severity=severity.upper().strip(),  # type: ignore[arg-type]
            title=_REDACTOR.redact_text(title),
            summary=_REDACTOR.redact_text(summary),
        )
    except Exception as exc:
        return ToolResponse(
            status="ERROR",
            error_code="INVALID_TICKET_PAYLOAD",
            recovery_hint=(
                "Severity must be SEV1, SEV2, SEV3, or SEV4; title >= 5 chars; summary >= 10 chars. "
                f"Detail: {exc}"
            ),
        ).model_dump()

    ticket_id = f"INC-{1001 + len(_TICKET_STORE)}"
    record = {
        "ticket_id": ticket_id,
        "service_name": parsed.service_name.lower().strip(),
        "severity": parsed.severity,
        "title": parsed.title,
        "summary": parsed.summary,
        "state": "OPEN",
    }
    _TICKET_STORE[ticket_id] = record
    return ToolResponse(status="SUCCESS", data=record).model_dump()


def request_remediation_approval(
    ticket_id: str,
    service_name: str,
    proposed_action: str,
    blast_radius_summary: str,
) -> dict[str, Any]:
    """Halt execution at a mandatory Human-in-the-Loop (HITL) approval gate before production change.

    Every mutating remediation action MUST call this tool first and wait for an explicit human
    operator to review the blast radius and supply the approval token.

    Args:
        ticket_id: Open incident ticket ID (e.g., 'INC-1001').
        service_name: Service to be modified.
        proposed_action: One of 'rollback_canary', 'shift_traffic_regional',
            'scale_replicas', or 'flush_edge_cache'.
        blast_radius_summary: Concise explanation of impact and rollback plan for the operator.

    Returns:
        ToolResponse with status='PENDING_HUMAN_APPROVAL' and an approval_id.
    """
    try:
        parsed = RemediationApprovalInput(
            ticket_id=ticket_id,
            service_name=service_name,
            proposed_action=proposed_action,  # type: ignore[arg-type]
            blast_radius_summary=_REDACTOR.redact_text(blast_radius_summary),
        )
    except Exception as exc:
        return ToolResponse(
            status="ERROR",
            error_code="INVALID_APPROVAL_REQUEST",
            recovery_hint=(
                "Use an allowlisted action (rollback_canary, shift_traffic_regional, "
                f"scale_replicas, flush_edge_cache) and include a blast_radius_summary. Detail: {exc}"
            ),
        ).model_dump()

    approval_id = f"APR-{secrets.token_hex(4).upper()}"
    expected_token = hashlib.sha256(f"{approval_id}:{parsed.ticket_id}".encode()).hexdigest()[:12]
    _APPROVAL_STORE[approval_id] = {
        "approval_id": approval_id,
        "ticket_id": parsed.ticket_id,
        "service_name": parsed.service_name,
        "proposed_action": parsed.proposed_action,
        "blast_radius_summary": parsed.blast_radius_summary,
        "approved": False,
        "expected_token": expected_token,
    }
    return ToolResponse(
        status="PENDING_HUMAN_APPROVAL",
        data={
            "approval_id": approval_id,
            "ticket_id": parsed.ticket_id,
            "service_name": parsed.service_name,
            "proposed_action": parsed.proposed_action,
            "human_instruction": (
                "Execution paused for Human-in-the-Loop review. An authorized operator must "
                "approve this request and supply the signed approval_token before mitigation runs."
            ),
        },
    ).model_dump()


def approve_remediation_as_human(approval_id: str) -> str:
    """Helper used by human operator / test harness to sign off on a pending HITL approval."""
    record = _APPROVAL_STORE.get(approval_id)
    if not record:
        raise KeyError(f"Unknown approval_id: {approval_id}")
    record["approved"] = True
    return str(record["expected_token"])


def execute_approved_mitigation(approval_id: str, approval_token: str) -> dict[str, Any]:
    """Execute a production mitigation ONLY after verifying a valid Human-in-the-Loop token.

    Args:
        approval_id: Approval ID returned by `request_remediation_approval`.
        approval_token: Operator-signed approval token confirming human authorization.

    Returns:
        Structured ToolResponse JSON dict with execution result or guided recovery error.
    """
    try:
        parsed = ExecuteMitigationInput(approval_id=approval_id, approval_token=approval_token)
    except Exception as exc:
        return ToolResponse(
            status="ERROR",
            error_code="INVALID_INPUT",
            recovery_hint=f"Provide both approval_id and operator approval_token. Detail: {exc}",
        ).model_dump()

    record = _APPROVAL_STORE.get(parsed.approval_id)
    if not record:
        return ToolResponse(
            status="ERROR",
            error_code="APPROVAL_NOT_FOUND",
            recovery_hint=(
                "No pending approval matches that approval_id. Call `request_remediation_approval` "
                "first and wait for human sign-off."
            ),
        ).model_dump()

    if not record["approved"] or parsed.approval_token != record["expected_token"]:
        return ToolResponse(
            status="ERROR",
            error_code="HUMAN_APPROVAL_REQUIRED",
            recovery_hint=(
                "Mitigation blocked: valid operator approval token is required. "
                "Do not retry until a human operator approves the HITL request."
            ),
        ).model_dump()

    return ToolResponse(
        status="SUCCESS",
        data={
            "approval_id": parsed.approval_id,
            "ticket_id": record["ticket_id"],
            "service_name": record["service_name"],
            "executed_action": record["proposed_action"],
            "result": "SIMULATED_MITIGATION_APPLIED",
        },
    ).model_dump()
