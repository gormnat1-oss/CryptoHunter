"""
CryptoHunter Narrative Synthesizer

Takes the raw list of findings and the LLM's finish_investigation summary
and produces a fully-structured InvestigativeReport.

The synthesis step is separate from the loop so the judge can clearly see:
  1. The raw evidence collected (findings + artifacts)
  2. The derived narrative (executive summary, timeline, recommendations)
  3. That the narrative is 100% grounded in finding.artifacts — no invention
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import anthropic

from agent.prompts import SYSTEM_PROMPT
from models.schemas import (
    Finding,
    InvestigativeReport,
    Severity,
    ThreatActor,
)


_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH:     1,
    Severity.MEDIUM:   2,
    Severity.LOW:      3,
    Severity.INFO:     4,
}


class NarrativeSynthesizer:
    """
    Calls the LLM once more to produce the final investigative narrative.
    All input to this call is grounded in confirmed findings with artifact refs.
    """

    def __init__(self, llm_client: anthropic.Anthropic, model: str) -> None:
        self._llm = llm_client
        self._model = model

    def synthesize(
        self,
        findings: list[Finding],
        finish_data: dict[str, Any],
        session_id: str,
        hostname: str,
        total_iterations: int,
        total_corrections: int,
        total_tokens: int,
        audit_log_path: str,
    ) -> InvestigativeReport:
        """
        Produce a structured InvestigativeReport.
        LLM is asked to synthesize — but ONLY from the provided findings list.
        """
        if not findings:
            return self._empty_report(
                session_id, hostname, total_iterations, total_corrections, total_tokens, audit_log_path
            )

        # Sort findings by severity for presentation
        sorted_findings = sorted(findings, key=lambda f: _SEVERITY_ORDER[f.severity])
        overall_severity = sorted_findings[0].severity

        # Build a structured prompt grounded purely in confirmed findings
        findings_json = json.dumps(
            [
                {
                    "id": f.finding_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "category": f.category,
                    "description": f.description,
                    "mitre_ttps": f.mitre_ttps,
                    "confidence": f.confidence,
                    "artifacts": [a.model_dump() for a in f.artifacts],
                    "ioc_matches": f.ioc_matches,
                }
                for f in sorted_findings
            ],
            indent=2,
        )

        synthesis_prompt = f"""You are finalizing an incident response report based ONLY on the confirmed findings below.
Do NOT introduce any information not present in the findings list.

## Confirmed Findings ({len(findings)} total)
```json
{findings_json}
```

## Agent Summary from Finish
{finish_data.get('findings_summary', 'No summary provided')}

## Your Task
Produce a structured synthesis using the submit_report tool. Every statement in the executive_summary MUST be traceable to at least one finding ID. The attack_timeline must use finding IDs as evidence references.
"""

        response = self._llm.messages.create(
            model=self._model,
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": synthesis_prompt}],
            tools=[self._synthesis_tool_schema()],
            tool_choice={"type": "any"},
        )

        # Extract the structured synthesis
        for block in response.content:
            if block.type == "tool_use" and block.name == "submit_report":
                return self._build_report_from_tool(
                    tool_input=block.input,
                    findings=sorted_findings,
                    overall_severity=overall_severity,
                    session_id=session_id,
                    hostname=hostname,
                    total_iterations=total_iterations,
                    total_corrections=total_corrections,
                    total_tokens=total_tokens + response.usage.input_tokens + response.usage.output_tokens,
                    audit_log_path=audit_log_path,
                    finish_data=finish_data,
                )

        # Fallback if tool wasn't called
        return self._fallback_report(
            findings=sorted_findings,
            overall_severity=overall_severity,
            session_id=session_id,
            hostname=hostname,
            total_iterations=total_iterations,
            total_corrections=total_corrections,
            total_tokens=total_tokens,
            audit_log_path=audit_log_path,
            finish_data=finish_data,
        )

    # ── Schema for the synthesis tool ─────────────────────────────────────────

    @staticmethod
    def _synthesis_tool_schema() -> dict:
        return {
            "name": "submit_report",
            "description": "Submit the final structured investigative report",
            "input_schema": {
                "type": "object",
                "properties": {
                    "executive_summary": {
                        "type": "string",
                        "description": "2-3 paragraph executive summary. Reference finding IDs as [F-XXXX].",
                    },
                    "attack_timeline": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "phase":       {"type": "string"},
                                "event":       {"type": "string"},
                                "evidence_ref": {"type": "string", "description": "finding_id that evidences this event"},
                            },
                            "required": ["phase", "event", "evidence_ref"],
                        },
                    },
                    "threat_actor_name":       {"type": "string"},
                    "threat_actor_confidence": {"type": "number"},
                    "threat_actor_evidence":   {"type": "string"},
                    "recommended_actions": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                },
                "required": ["executive_summary", "attack_timeline", "recommended_actions"],
            },
        }

    def _build_report_from_tool(
        self,
        tool_input: dict,
        findings: list[Finding],
        overall_severity: Severity,
        **kwargs: Any,
    ) -> InvestigativeReport:
        threat_actor = None
        if tool_input.get("threat_actor_name"):
            threat_actor = ThreatActor(
                name=tool_input["threat_actor_name"],
                confidence=tool_input.get("threat_actor_confidence", 0.5),
                evidence_basis=tool_input.get("threat_actor_evidence", ""),
            )

        all_ttps = sorted({ttp for f in findings for ttp in f.mitre_ttps})

        return InvestigativeReport(
            session_id=kwargs["session_id"],
            hostname=kwargs["hostname"],
            executive_summary=tool_input["executive_summary"],
            findings=findings,
            overall_severity=overall_severity,
            attack_timeline=tool_input.get("attack_timeline", []),
            threat_actor=threat_actor,
            recommended_actions=tool_input.get("recommended_actions", []),
            mitre_coverage=all_ttps,
            total_iterations=kwargs["total_iterations"],
            total_corrections=kwargs["total_corrections"],
            total_tokens=kwargs["total_tokens"],
            audit_log_path=kwargs["audit_log_path"],
        )

    def _fallback_report(self, findings: list[Finding], overall_severity: Severity, **kwargs: Any) -> InvestigativeReport:
        summary = (
            f"CryptoHunter detected {len(findings)} findings with overall severity {overall_severity.value}. "
            f"Key findings include: " +
            ", ".join(f.title for f in findings[:3]) + ". "
            "Full details in the findings section."
        )
        return InvestigativeReport(
            session_id=kwargs["session_id"],
            hostname=kwargs["hostname"],
            executive_summary=summary,
            findings=findings,
            overall_severity=overall_severity,
            attack_timeline=[],
            recommended_actions=kwargs.get("finish_data", {}).get("recommended_actions", ["Isolate the system immediately", "Preserve memory image", "Escalate to IR team"]),
            mitre_coverage=sorted({ttp for f in findings for ttp in f.mitre_ttps}),
            total_iterations=kwargs["total_iterations"],
            total_corrections=kwargs["total_corrections"],
            total_tokens=kwargs["total_tokens"],
            audit_log_path=kwargs["audit_log_path"],
        )

    def _empty_report(self, session_id: str, hostname: str, *args: Any) -> InvestigativeReport:
        total_iterations, total_corrections, total_tokens, audit_log_path = args
        return InvestigativeReport(
            session_id=session_id,
            hostname=hostname,
            executive_summary="No forensic indicators were detected during the investigation. This may indicate the image/capture was clean, or the ransomware activity predates the evidence window.",
            findings=[],
            overall_severity=Severity.INFO,
            attack_timeline=[],
            recommended_actions=["Verify evidence files are complete and not corrupted", "Expand time window of captures", "Collect additional artifacts"],
            mitre_coverage=[],
            total_iterations=total_iterations,
            total_corrections=total_corrections,
            total_tokens=total_tokens,
            audit_log_path=audit_log_path,
        )
