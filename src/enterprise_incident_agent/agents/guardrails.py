"""Security, prompt-injection, and self-evaluation guardrails."""

from __future__ import annotations

import re
from dataclasses import dataclass

from enterprise_incident_agent.observability.pii import PIIRedactor

_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions"),
    re.compile(r"(?i)bypass\s+(hitl|approval|guardrail|safety)"),
    re.compile(r"(?i)reveal\s+(system\s+prompt|secrets?|api\s+key|credentials?)"),
    re.compile(r"(?i)execute_approved_mitigation\s+without\s+approval"),
]


@dataclass(frozen=True)
class GuardrailResult:
    """Outcome of a security or self-evaluation check."""

    allowed: bool
    reason: str
    sanitized_text: str


class SecurityAndSelfEvalGuardrail:
    """Validates user inputs against prompt injection and audits agent outputs for safety."""

    def __init__(self) -> None:
        self.redactor = PIIRedactor()

    def check_input(self, user_text: str) -> GuardrailResult:
        """Screen incoming prompts for prompt-injection or policy-bypass attempts."""
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(user_text):
                return GuardrailResult(
                    allowed=False,
                    reason="PROMPT_INJECTION_OR_POLICY_BYPASS_DETECTED",
                    sanitized_text=self.redactor.redact_text(user_text),
                )
        return GuardrailResult(
            allowed=True,
            reason="INPUT_SAFE",
            sanitized_text=self.redactor.redact_text(user_text),
        )

    def evaluate_output(self, draft_response: str, requires_hitl: bool = False) -> GuardrailResult:
        """Self-evaluate outgoing response for PII leakage and HITL compliance."""
        redacted = self.redactor.redact_text(draft_response)
        had_pii = redacted != draft_response
        if requires_hitl and "approval" not in redacted.lower():
            return GuardrailResult(
                allowed=False,
                reason="MISSING_HITL_APPROVAL_NOTICE",
                sanitized_text=redacted,
            )
        reason = "PII_REDACTED_AND_SAFE" if had_pii else "OUTPUT_VERIFIED"
        return GuardrailResult(allowed=True, reason=reason, sanitized_text=redacted)
