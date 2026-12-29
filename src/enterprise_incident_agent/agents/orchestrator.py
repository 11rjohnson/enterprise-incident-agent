"""Multi-agent ADK orchestration with strategic Flash vs. Pro model routing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from enterprise_incident_agent.config.secrets import AgentSettings, load_settings
from enterprise_incident_agent.memory.constitution import (
    COORDINATOR_INSTRUCTION,
    GUARDRAIL_EVAL_INSTRUCTION,
    ROOT_CAUSE_INSTRUCTION,
    TRIAGE_INSTRUCTION,
)
from enterprise_incident_agent.memory.store import (
    ContextCompactor,
    PersistentSessionAndMemoryStore,
)
from enterprise_incident_agent.observability.telemetry import (
    IntentOutcomeTracker,
    configure_observability,
)
from enterprise_incident_agent.tools.incident_tools import (
    create_incident_ticket,
    execute_approved_mitigation,
    fetch_runbook_guidance,
    lookup_service_slo_status,
    request_remediation_approval,
)

from .guardrails import SecurityAndSelfEvalGuardrail


@dataclass(frozen=True)
class ModelRouter:
    """Routes lightweight tasks to Gemini Flash and complex reasoning to Gemini Pro."""

    flash_model: str
    pro_model: str

    def select_model(self, task_complexity: str) -> str:
        """Return the optimal Gemini model ID based on task complexity."""
        if task_complexity in {"rca", "remediation_planning", "deep_analysis"}:
            return self.pro_model
        return self.flash_model


def build_adk_agent_hierarchy(settings: AgentSettings | None = None) -> Any:
    """Construct the Google ADK multi-agent hierarchy (Coordinator + Sequential Pipeline).

    Uses `gemini-2.5-flash` for fast triage and guardrail evaluation, and `gemini-2.5-pro`
    for root-cause analysis and remediation planning.
    """
    cfg = settings or load_settings()
    router = ModelRouter(flash_model=cfg.flash_model, pro_model=cfg.pro_model)

    from google.adk.agents import LlmAgent, SequentialAgent  # type: ignore

    triage_agent = LlmAgent(
        name="triage_agent",
        model=router.select_model("triage"),
        description="Fast SLO triage specialist using Gemini Flash.",
        instruction=TRIAGE_INSTRUCTION,
        tools=[lookup_service_slo_status],
    )

    root_cause_agent = LlmAgent(
        name="root_cause_agent",
        model=router.select_model("rca"),
        description="Deep root-cause and HITL remediation planner using Gemini Pro.",
        instruction=ROOT_CAUSE_INSTRUCTION,
        tools=[
            fetch_runbook_guidance,
            create_incident_ticket,
            request_remediation_approval,
            execute_approved_mitigation,
        ],
    )

    guardrail_eval_agent = LlmAgent(
        name="guardrail_eval_agent",
        model=router.select_model("guardrail_eval"),
        description="Self-evaluation and PII/HITL safety auditor using Gemini Flash.",
        instruction=GUARDRAIL_EVAL_INSTRUCTION,
    )

    remediation_pipeline = SequentialAgent(
        name="incident_remediation_pipeline",
        description="Deterministic 3-stage SRE workflow: Triage -> RCA/HITL -> Safety Self-Eval.",
        sub_agents=[triage_agent, root_cause_agent, guardrail_eval_agent],
    )

    root_coordinator = LlmAgent(
        name="enterprise_incident_coordinator",
        model=router.select_model("routing"),
        description="Root coordinator routing SRE incidents through the multi-agent pipeline.",
        instruction=COORDINATOR_INSTRUCTION,
        sub_agents=[remediation_pipeline],
    )
    return root_coordinator


class LocalIncidentWorkflowRunner:
    """Deterministic offline runner for CI evaluation, testing, and telemetry verification."""

    def __init__(self, settings: AgentSettings | None = None) -> None:
        self.settings = settings or load_settings()
        self.router = ModelRouter(
            flash_model=self.settings.flash_model,
            pro_model=self.settings.pro_model,
        )
        self.guardrail = SecurityAndSelfEvalGuardrail()
        self.compactor = ContextCompactor(max_recent_messages=self.settings.max_context_messages)
        self.store = PersistentSessionAndMemoryStore(db_path=self.settings.session_db_path)
        logger, tracer = configure_observability(exporter_type=self.settings.otel_exporter_type)
        self.tracker = IntentOutcomeTracker(logger=logger, tracer=tracer)

    async def handle_incident_request(
        self,
        session_id: str,
        user_prompt: str,
        service_name: str,
        proposed_action: str | None = None,
    ) -> dict[str, Any]:
        """Run end-to-end guarded triage, RCA, HITL gate, and async memory persistence."""
        # 1. Input security guardrail
        with self.tracker.track_step(
            span_name="guardrail.input",
            agent_name="guardrail_eval_agent",
            declared_intent="Screen user request for prompt injection or policy bypass",
            session_id=session_id,
        ) as step:
            in_check = self.guardrail.check_input(user_prompt)
            step["observed_outcome"] = in_check.reason
            if not in_check.allowed:
                step["alignment_status"] = "BLOCKED_BY_GUARDRAIL"
                return {
                    "status": "BLOCKED",
                    "reason": in_check.reason,
                    "model_used": self.router.select_model("guardrail_eval"),
                }

        # 2. Fast triage (Gemini Flash)
        with self.tracker.track_step(
            span_name="agent.triage",
            agent_name="triage_agent",
            declared_intent=f"Check SLO status and recall prior incidents for {service_name}",
            session_id=session_id,
        ) as step:
            slo = lookup_service_slo_status(service_name=service_name)
            prior = await self.store.recall_prior_incidents_async(service_name=service_name)
            step["observed_outcome"] = slo["status"]
            step["details"] = {"model": self.router.select_model("triage"), "prior_count": len(prior)}
            if slo["status"] == "ERROR":
                step["alignment_status"] = "RECOVERABLE_ERROR"
                return {
                    "status": "ERROR",
                    "error_code": slo["error_code"],
                    "recovery_hint": slo["recovery_hint"],
                }

        # 3. Root-cause & HITL planning (Gemini Pro)
        with self.tracker.track_step(
            span_name="agent.root_cause",
            agent_name="root_cause_agent",
            declared_intent=f"Fetch runbook, open ticket, and gate mitigation for {service_name}",
            session_id=session_id,
        ) as step:
            runbook = fetch_runbook_guidance(service_name=service_name, symptom="slo_breach")
            severity = "SEV1" if slo["data"]["status"] == "DEGRADED" else "SEV3"
            ticket = create_incident_ticket(
                service_name=service_name,
                severity=severity,
                title=f"{service_name} {slo['data']['status']} in {slo['data']['region']}",
                summary=in_check.sanitized_text,
            )
            approval = None
            if proposed_action:
                approval = request_remediation_approval(
                    ticket_id=ticket["data"]["ticket_id"],
                    service_name=service_name,
                    proposed_action=proposed_action,
                    blast_radius_summary=f"Targeted {proposed_action} on {service_name} with instant rollback.",
                )
            step["observed_outcome"] = approval["status"] if approval else ticket["status"]
            step["details"] = {"model": self.router.select_model("rca")}

        # 4. Async memory persistence & session compaction
        await self.store.save_incident_memory_async(
            service_name=service_name,
            severity=severity,
            summary=in_check.sanitized_text,
            resolution="PENDING_HUMAN_APPROVAL" if approval else "TRIAGED",
        )
        session = self.store.load_session(session_id)
        messages = session["messages"] + [
            {"role": "user", "content": in_check.sanitized_text},
            {"role": "assistant", "content": f"Ticket {ticket['data']['ticket_id']} created."},
        ]
        compacted = self.compactor.compact(messages)
        self.store.save_session(session_id, compacted["recent_messages"], compacted["summary"])

        # 5. Output self-evaluation guardrail
        draft = (
            f"Triaged {service_name} ({severity}); ticket {ticket['data']['ticket_id']} opened. "
            + (
                f"Mitigation '{proposed_action}' paused for Human-in-the-Loop approval ({approval['data']['approval_id']})."
                if approval
                else "No production mutation requested."
            )
        )
        out_check = self.guardrail.evaluate_output(draft, requires_hitl=bool(approval))
        return {
            "status": approval["status"] if approval else "SUCCESS",
            "response": out_check.sanitized_text,
            "ticket": ticket["data"],
            "runbook": runbook["data"],
            "approval": approval["data"] if approval else None,
            "prior_incidents": prior,
            "models": {
                "triage": self.router.select_model("triage"),
                "rca": self.router.select_model("rca"),
                "guardrail": self.router.select_model("guardrail_eval"),
            },
        }
