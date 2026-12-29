"""Google ADK entry point exporting `root_agent` for `adk run`, `adk web`, and Agent Engine."""

from enterprise_incident_agent.agents.orchestrator import build_adk_agent_hierarchy
from enterprise_incident_agent.config.secrets import load_settings
from enterprise_incident_agent.observability.telemetry import configure_observability

_settings = load_settings()
configure_observability(exporter_type=_settings.otel_exporter_type)

try:
    root_agent = build_adk_agent_hierarchy(_settings)
except ImportError:  # Allows importing module in lightweight CI environments without google-adk.
    root_agent = None
