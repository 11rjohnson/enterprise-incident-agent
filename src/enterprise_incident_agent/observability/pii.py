"""Active PII and secret redaction for logs, traces, and persistent memory."""

from __future__ import annotations

import re
from typing import Any

_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("PHONE", re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("IPV4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("API_KEY", re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b")),
    ("BEARER", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*")),
]

_SENSITIVE_FIELD_NAMES = frozenset(
    {"password", "secret", "token", "api_key", "authorization", "ssn", "credit_card", "email"}
)


class PIIRedactor:
    """Deterministic scrubber that redacts PII and secrets from text and nested dicts."""

    def redact_text(self, text: str) -> str:
        """Replace all matched PII and credential patterns in a string."""
        cleaned = text
        for label, pattern in _REDACTION_PATTERNS:
            cleaned = pattern.sub(f"[REDACTED_{label}]", cleaned)
        return cleaned

    def redact_payload(self, value: Any) -> Any:
        """Recursively redact PII from dicts, lists, and strings."""
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, list):
            return [self.redact_payload(item) for item in value]
        if isinstance(value, dict):
            redacted: dict[str, Any] = {}
            for key, item in value.items():
                if str(key).lower() in _SENSITIVE_FIELD_NAMES:
                    redacted[key] = "[REDACTED_FIELD]"
                else:
                    redacted[key] = self.redact_payload(item)
            return redacted
        return value
