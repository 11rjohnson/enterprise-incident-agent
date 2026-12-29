# Enterprise Incident Triage & Remediation Agent (Google ADK)

A synthetic, production-patterned **Enterprise Agents** multi-agent system built with **Google Agent Development Kit (ADK)** for automated Site Reliability Engineering (SRE) incident triage, root-cause analysis, and Human-in-the-Loop (HITL) production mitigation.

> **Synthetic Demo Notice:** All services (`checkout-api`, `inventory-db`, `payment-gateway`), SLO metrics, and runbooks in this repository are 100% synthetic. No customer data, production credentials, or proprietary resources are included.

## Architecture

```mermaid
flowchart LR
    User["SRE Operator"] --> GuardIn["Input Security Guardrail\n(Prompt Injection & PII Scrub)"]
    GuardIn --> Coord["enterprise_incident_coordinator\n(Gemini 2.5 Flash)"]
    Coord --> Triage["triage_agent\n(Gemini 2.5 Flash)"]
    Triage --> RCA["root_cause_agent\n(Gemini 2.5 Pro)"]
    RCA --> HITL["Human-in-the-Loop Gate\n(PENDING_HUMAN_APPROVAL)"]
    HITL --> Eval["guardrail_eval_agent\n(Gemini 2.5 Flash)"]
    Eval --> User

    Triage -.-> Mem["SQLite Persistent Session &\nAsync Incident Memory Bank"]
    RCA -.-> Mem
    Coord -.-> OTel["Structured JSON Logs +\nOpenTelemetry Cloud Trace"]
```

## AgentOps Design Coverage

| Pillar | Implementation | Source |
| :--- | :--- | :--- |
| **Tool & Interface Design** | Descriptive tool names, full Google-style docstrings, strict Pydantic JSON input/output schemas (`ToolResponse`), and guided recovery errors | `src/enterprise_incident_agent/tools/` |
| **Context & Memory** | Explicit system prompt constitution, sliding-window `ContextCompactor` + `ContextCacheSpec`, persistent SQLite session DB, and non-blocking `async` memory recall/persistence | `src/enterprise_incident_agent/memory/` |
| **Orchestration & Logic** | Google ADK `LlmAgent` + `SequentialAgent` coordinator pipeline, `ModelRouter` (Flash for triage/eval, Pro for RCA), input/output security guardrails, and mandatory HITL approval tokens | `src/enterprise_incident_agent/agents/` |
| **Observability & Tracing** | Cloud Logging-ready `StructuredJsonFormatter`, `IntentOutcomeTracker` (declared intent vs. observed outcome), OpenTelemetry distributed spans (`CloudTraceSpanExporter`), and active `PIIRedactor` | `src/enterprise_incident_agent/observability/` |
| **Infrastructure & CI/CD** | Automated golden-dataset evaluator (`eval/run_eval.py`), `pytest` suite, GitHub Actions CI (`.github/workflows/ci.yml`), Terraform IaC (`terraform/`), and Secret Manager injection (`SecretManagerProvider`) | `eval/`, `tests/`, `terraform/`, `config/secrets.py` |

## Quick Start (Local Development)

```bash
# 1. Create virtual environment and install dependencies
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"

# 2. Configure local environment (never commit .env)
cp .env.example .env

# 3. Run unit & integration tests
PYTHONPATH=src pytest -v

# 4. Run automated golden-dataset evaluation suite
PYTHONPATH=src python eval/run_eval.py
```

## Deploying with Terraform & Google Agents CLI / ADK

### 1. Provision GCP Infrastructure (Least-Privilege SA, Secret Manager, APIs)

```bash
cd terraform
terraform init
terraform plan -var="project_id=YOUR_GCP_PROJECT_ID" -var="region=us-central1"
terraform apply -var="project_id=YOUR_GCP_PROJECT_ID" -var="region=us-central1"
```

### 2. Inject Runtime Secrets via Secret Manager (Zero Hardcoded Keys)

```bash
echo -n "your-synthetic-webhook-token" | \
  gcloud secrets versions add pager-webhook-token --data-file=- --project=YOUR_GCP_PROJECT_ID
```

### 3. Run or Deploy with ADK / `google-agents-cli`

```bash
# Interactive local ADK web UI
adk web src/

# Or scaffold/deploy to Vertex AI Agent Engine using google-agents-cli
uvx google-agents-cli deploy \
  --project YOUR_GCP_PROJECT_ID \
  --region us-central1 \
  --agent-module enterprise_incident_agent.agent:root_agent
```
