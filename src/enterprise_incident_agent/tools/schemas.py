"""Explicit Pydantic JSON input/output schemas for all incident agent tools."""

from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class ToolResponse(BaseModel):
    """Standardized JSON response envelope returned by every tool."""

    status: Literal["SUCCESS", "ERROR", "PENDING_HUMAN_APPROVAL"] = Field(
        description="Execution status of the tool call."
    )
    data: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured output payload on success or pending approval.",
    )
    error_code: Optional[str] = Field(
        default=None,
        description="Machine-readable error code when status is ERROR.",
    )
    recovery_hint: Optional[str] = Field(
        default=None,
        description="Actionable recovery instruction guiding the agent on how to recover.",
    )


class ServiceSLOLookupInput(BaseModel):
    """Input schema for checking synthetic service SLO status."""

    service_name: str = Field(
        description="Service identifier (e.g., 'checkout-api', 'inventory-db', 'payment-gateway')."
    )
    region: str = Field(
        default="us-central1",
        description="Cloud region to inspect (e.g., 'us-central1', 'us-east1').",
    )


class IncidentTicketInput(BaseModel):
    """Input schema for creating an incident tracking ticket."""

    service_name: str = Field(description="Impacted service name.")
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"] = Field(
        description="Incident severity level."
    )
    title: str = Field(min_length=5, max_length=160, description="Short incident headline.")
    summary: str = Field(min_length=10, description="Detailed technical summary.")


class RunbookQueryInput(BaseModel):
    """Input schema for querying SRE runbooks."""

    service_name: str = Field(description="Service name to retrieve runbook steps for.")
    symptom: str = Field(description="Observed failure symptom (e.g., 'high_latency', '5xx_spike').")


class RemediationApprovalInput(BaseModel):
    """Input schema for requesting explicit Human-in-the-Loop (HITL) approval."""

    ticket_id: str = Field(description="Associated incident ticket ID (e.g., 'INC-1001').")
    service_name: str = Field(description="Target service for mitigation.")
    proposed_action: Literal[
        "rollback_canary", "shift_traffic_regional", "scale_replicas", "flush_edge_cache"
    ] = Field(description="Allowlisted production mitigation action.")
    blast_radius_summary: str = Field(
        min_length=10,
        description="Clear summary of customer impact and rollback plan for the human approver.",
    )


class ExecuteMitigationInput(BaseModel):
    """Input schema for executing a human-approved mitigation action."""

    approval_id: str = Field(description="Approval request ID returned by request_remediation_approval.")
    approval_token: str = Field(description="Explicit operator-signed approval token.")
