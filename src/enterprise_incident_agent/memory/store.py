"""Persistent SQLite session store, context compaction, and async Memory Bank."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enterprise_incident_agent.observability.pii import PIIRedactor


@dataclass(frozen=True)
class ContextCacheSpec:
    """Declarative Vertex AI Context Caching configuration for static constitution & runbooks."""

    cache_id: str = "acme-sre-constitution-v1"
    ttl_seconds: int = 3600
    min_tokens_threshold: int = 4096


class ContextCompactor:
    """Prevents context bloat by compacting older turns into a rolling structured summary."""

    def __init__(self, max_recent_messages: int = 8) -> None:
        self.max_recent_messages = max_recent_messages
        self.redactor = PIIRedactor()

    def compact(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        """Compact conversation history when it exceeds `max_recent_messages`.

        Args:
            messages: Ordered list of {'role': ..., 'content': ...} turns.

        Returns:
            Dict containing compacted 'summary', preserved 'recent_messages', and 'compacted_count'.
        """
        sanitized = [
            {"role": m.get("role", "user"), "content": self.redactor.redact_text(m.get("content", ""))}
            for m in messages
        ]
        if len(sanitized) <= self.max_recent_messages:
            return {
                "summary": "",
                "recent_messages": sanitized,
                "compacted_count": 0,
            }

        older = sanitized[: -self.max_recent_messages]
        recent = sanitized[-self.max_recent_messages :]
        key_points = [
            f"[{turn['role']}] {turn['content'][:140].strip()}"
            for turn in older
        ]
        summary = "Compacted prior context:\n" + "\n".join(f"- {pt}" for pt in key_points)
        return {
            "summary": summary,
            "recent_messages": recent,
            "compacted_count": len(older),
        }


class PersistentSessionAndMemoryStore:
    """SQLite-backed persistent session DB + async long-term incident Memory Bank."""

    def __init__(self, db_path: str = "sessions.db") -> None:
        self.db_path = Path(db_path)
        self.redactor = PIIRedactor()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL,
                    compacted_summary TEXT NOT NULL,
                    messages_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    service_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    resolution TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_session(
        self,
        session_id: str,
        messages: list[dict[str, str]],
        compacted_summary: str = "",
    ) -> None:
        """Persist redacted session turns and compacted summary to SQLite."""
        redacted_msgs = self.redactor.redact_payload(messages)
        redacted_summary = self.redactor.redact_text(compacted_summary)
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (session_id, updated_at, compacted_summary, messages_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    updated_at=excluded.updated_at,
                    compacted_summary=excluded.compacted_summary,
                    messages_json=excluded.messages_json
                """,
                (session_id, now, redacted_summary, json.dumps(redacted_msgs)),
            )
            conn.commit()

    def load_session(self, session_id: str) -> dict[str, Any]:
        """Load persisted session turns and compacted summary from SQLite."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT compacted_summary, messages_json, updated_at FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if not row:
            return {"session_id": session_id, "compacted_summary": "", "messages": [], "updated_at": None}
        return {
            "session_id": session_id,
            "compacted_summary": row[0],
            "messages": json.loads(row[1]),
            "updated_at": row[2],
        }

    def _save_memory_sync(self, service_name: str, severity: str, summary: str, resolution: str) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incident_memories (service_name, severity, summary, resolution, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    service_name.lower().strip(),
                    severity.upper().strip(),
                    self.redactor.redact_text(summary),
                    self.redactor.redact_text(resolution),
                    now,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    async def save_incident_memory_async(
        self,
        service_name: str,
        severity: str,
        summary: str,
        resolution: str,
    ) -> int:
        """Persist a redacted incident memory asynchronously without blocking the event loop."""
        return await asyncio.to_thread(
            self._save_memory_sync, service_name, severity, summary, resolution
        )

    def _recall_memories_sync(self, service_name: str, limit: int = 5) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, service_name, severity, summary, resolution, created_at
                FROM incident_memories
                WHERE service_name = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (service_name.lower().strip(), limit),
            ).fetchall()
        return [
            {
                "memory_id": r[0],
                "service_name": r[1],
                "severity": r[2],
                "summary": r[3],
                "resolution": r[4],
                "created_at": r[5],
            }
            for r in rows
        ]

    async def recall_prior_incidents_async(
        self,
        service_name: str,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Asynchronously query prior incident memories for a service."""
        return await asyncio.to_thread(self._recall_memories_sync, service_name, limit)
