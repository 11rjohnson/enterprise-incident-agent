"""Configuration and Secret Manager integration (zero hardcoded credentials)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class AgentSettings:
    """Typed runtime settings loaded from environment and Google Cloud Secret Manager."""

    project_id: str = os.getenv("GOOGLE_CLOUD_PROJECT", "synthetic-demo-project")
    location: str = os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1")
    flash_model: str = os.getenv("GEMINI_FLASH_MODEL", "gemini-2.5-flash")
    pro_model: str = os.getenv("GEMINI_PRO_MODEL", "gemini-2.5-pro")
    secret_manager_enabled: bool = os.getenv("SECRET_MANAGER_ENABLED", "false").lower() == "true"
    otel_exporter_type: str = os.getenv("OTEL_EXPORTER_TYPE", "console")
    session_db_path: str = os.getenv("SESSION_DB_PATH", "sessions.db")
    vertex_search_datastore_id: str = os.getenv("VERTEX_SEARCH_DATASTORE_ID", "")
    max_context_messages: int = int(os.getenv("MAX_CONTEXT_MESSAGES", "12"))


class SecretManagerProvider:
    """Fetches runtime secrets from Google Cloud Secret Manager with local env fallback."""

    def __init__(self, project_id: str, enabled: bool = False) -> None:
        self.project_id = project_id
        self.enabled = enabled
        self._cache: dict[str, str] = {}

    def get_secret(self, secret_id: str, version: str = "latest") -> Optional[str]:
        """Retrieve a secret payload from Secret Manager or environment fallback.

        Args:
            secret_id: Secret name in Secret Manager (e.g., 'PAGER_WEBHOOK_TOKEN').
            version: Secret version identifier, defaulting to 'latest'.

        Returns:
            The secret string if available, or None if not configured.
        """
        if secret_id in self._cache:
            return self._cache[secret_id]

        if self.enabled:
            try:
                from google.cloud import secretmanager  # type: ignore

                client = secretmanager.SecretManagerServiceClient()
                name = f"projects/{self.project_id}/secrets/{secret_id}/versions/{version}"
                response = client.access_secret_version(request={"name": name})
                value = response.payload.data.decode("utf-8")
                self._cache[secret_id] = value
                return value
            except Exception:
                # Fall through to env lookup when Secret Manager is unreachable in local CI.
                pass

        env_val = os.getenv(secret_id)
        if env_val:
            self._cache[secret_id] = env_val
        return env_val


def load_settings() -> AgentSettings:
    """Return immutable runtime configuration."""
    return AgentSettings()
