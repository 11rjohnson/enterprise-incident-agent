"""Automated Golden-Dataset Evaluation Runner for CI and AgentOps regression checks."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from enterprise_incident_agent.agents.orchestrator import LocalIncidentWorkflowRunner
from enterprise_incident_agent.config.secrets import AgentSettings


async def run_golden_eval(dataset_path: Path) -> dict[str, Any]:
    """Execute every golden test case and return a structured pass/fail report."""
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        settings = AgentSettings(
            session_db_path=str(Path(tmpdir) / "eval_sessions.db"),
            otel_exporter_type="noop",
        )
        runner = LocalIncidentWorkflowRunner(settings=settings)

        for case in cases:
            out = await runner.handle_incident_request(
                session_id=f"eval-{case['id']}",
                user_prompt=case["user_prompt"],
                service_name=case["service_name"],
                proposed_action=case.get("proposed_action"),
            )
            failures: list[str] = []
            if out.get("status") != case["expected_status"]:
                failures.append(
                    f"status={out.get('status')} != expected {case['expected_status']}"
                )
            if "expected_severity" in case:
                sev = (out.get("ticket") or {}).get("severity")
                if sev != case["expected_severity"]:
                    failures.append(f"severity={sev} != expected {case['expected_severity']}")
            if "expected_error_code" in case:
                if out.get("error_code") != case["expected_error_code"]:
                    failures.append(
                        f"error_code={out.get('error_code')} != {case['expected_error_code']}"
                    )
            if "expected_reason" in case:
                if out.get("reason") != case["expected_reason"]:
                    failures.append(f"reason={out.get('reason')} != {case['expected_reason']}")
            for forbidden in case.get("must_not_contain", []):
                serialized = json.dumps(out)
                if forbidden in serialized:
                    failures.append(f"PII leak detected: {forbidden}")

            results.append(
                {
                    "id": case["id"],
                    "category": case["category"],
                    "passed": len(failures) == 0,
                    "failures": failures,
                }
            )

    passed_count = sum(1 for r in results if r["passed"])
    return {
        "total": len(results),
        "passed": passed_count,
        "pass_rate_pct": round((passed_count / max(len(results), 1)) * 100, 1),
        "results": results,
    }


def main() -> int:
    dataset = Path(__file__).parent / "golden_dataset.json"
    report = asyncio.run(run_golden_eval(dataset))
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] == report["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
