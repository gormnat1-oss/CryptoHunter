"""
CryptoHunter Core Agentic Loop

Implements the ReAct (Reason + Act) pattern with mandatory self-correction:

  ┌──────────────────────────────────────────────────────────────┐
  │  LLM Reason  →  select tool + params                        │
  │       ↓                                                      │
  │  execute_with_correction()                                   │
  │    ├─ attempt 1: run tool                                    │
  │    ├─ if FAILURE: LLM diagnoses → corrected params → retry  │
  │    ├─ attempt 2: run tool                                    │
  │    ├─ if FAILURE: LLM diagnoses → corrected params → retry  │
  │    └─ attempt 3: mark EXHAUSTED, log, continue              │
  │       ↓                                                      │
  │  parse output → extract findings → log audit entry          │
  │       ↓                                                      │
  │  feed observation back to LLM                               │
  │       ↓                                                      │
  │  repeat until LLM calls finish_investigation()              │
  └──────────────────────────────────────────────────────────────┘

Hackathon criteria addressed here:
  [Self-Correction]  execute_with_correction() — fully autonomous retry loop
  [Auditability]     Every iteration written to NDJSON audit log verbatim
  [Traceable]        Findings only created when tool output supplies an artifact_key
  [Reasoning]        LLM thought captured per iteration before any tool call
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import anthropic

from agent.prompts import (
    SYSTEM_PROMPT,
    build_error_correction_prompt,
    build_investigation_context,
)
from audit.logger import AuditLogger
from models.schemas import (
    AgentIteration,
    AgentPhase,
    ArtifactRef,
    CorrectionAttempt,
    Finding,
    LLMUsage,
    Severity,
    ToolResult,
    ToolStatus,
)
from rag.client import RAGClient
from tools.base import ForensicTool
from tools.registry import ToolRegistry


# ── Constants ─────────────────────────────────────────────────────────────────

MAX_ITERATIONS = 25
MAX_CORRECTIONS_PER_TOOL = 3
MODEL = "claude-opus-4-7"          # most capable for complex forensic reasoning
MAX_TOKENS = 4096


# ── Self-Correction Engine ────────────────────────────────────────────────────

class SelfCorrectionEngine:
    """
    Wraps tool execution with an autonomous correction loop.
    When a tool fails, the LLM is shown the exact error message and
    asked to diagnose the root cause and produce corrected parameters.
    This loop runs entirely without human intervention.
    """

    def __init__(
        self,
        llm_client: anthropic.Anthropic,
        audit_logger: AuditLogger,
        model: str = MODEL,
    ) -> None:
        self._llm = llm_client
        self._logger = audit_logger
        self._model = model

    def execute_with_correction(
        self,
        tool: ForensicTool,
        params: dict[str, Any],
        iteration_number: int,
        conversation_history: list[dict],
    ) -> tuple[ToolResult, list[CorrectionAttempt]]:
        """
        Execute tool, retrying with LLM-generated corrections on failure.
        Returns the final ToolResult and list of all CorrectionAttempts made.
        """
        corrections: list[CorrectionAttempt] = []
        current_params = params
        last_result: Optional[ToolResult] = None

        for attempt in range(1, MAX_CORRECTIONS_PER_TOOL + 1):
            result = tool.execute(current_params, attempt=attempt)
            last_result = result

            if result.succeeded:
                return result, corrections

            # ── Tool failed — engage autonomous correction ─────────────────
            error_code = tool.classify_error(result)
            failure_reason = f"[{error_code}] exit={result.exit_code}: {result.stderr[:300]}"

            if attempt == MAX_CORRECTIONS_PER_TOOL:
                # Exhausted — return the failed result
                final = ToolResult(
                    tool_name=result.tool_name,
                    status=ToolStatus.EXHAUSTED,
                    exit_code=result.exit_code,
                    stdout=result.stdout,
                    stderr=result.stderr + f"\n[RETRIES EXHAUSTED after {attempt} attempts]",
                    duration_ms=result.duration_ms,
                    attempt=attempt,
                    command_run=result.command_run,
                )
                return final, corrections

            # Ask LLM to diagnose and produce corrected params
            llm_diagnosis, corrected_params = self._request_correction(
                tool=tool,
                original_params=current_params,
                error_code=error_code,
                error_message=result.stderr,
                attempt=attempt,
                conversation_history=conversation_history,
            )

            correction = CorrectionAttempt(
                attempt_number=attempt,
                original_command=result.command_run,
                failure_reason=failure_reason,
                llm_diagnosis=llm_diagnosis,
                corrected_command=tool.build_command(corrected_params),
                corrected_params=corrected_params,
            )
            corrections.append(correction)

            # Log the correction event to the audit trail
            self._logger.log_correction(
                correction=correction,
                context={"iteration_number": iteration_number, "tool": tool.name},
            )

            current_params = corrected_params

        return last_result, corrections  # fallback (shouldn't reach here)

    def _request_correction(
        self,
        tool: ForensicTool,
        original_params: dict[str, Any],
        error_code: str,
        error_message: str,
        attempt: int,
        conversation_history: list[dict],
    ) -> tuple[str, dict[str, Any]]:
        """
        Call the LLM with the failure context.
        Returns (diagnosis_text, corrected_params_dict).
        """
        correction_prompt = build_error_correction_prompt(
            tool_name=tool.name,
            original_params=original_params,
            error_message=error_message,
            error_code=error_code,
            attempt=attempt,
            max_attempts=MAX_CORRECTIONS_PER_TOOL,
        )

        # Append the correction request to a copy of the conversation
        messages = conversation_history + [
            {"role": "user", "content": correction_prompt}
        ]

        # Use structured output to get the corrected params cleanly
        response = self._llm.messages.create(
            model=self._model,
            max_tokens=1024,
            system=SYSTEM_PROMPT,
            messages=messages,
            tools=[{
                "name": "submit_corrected_params",
                "description": "Submit your diagnosis and corrected tool parameters",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "diagnosis": {"type": "string", "description": "Root cause of the failure"},
                        "corrected_params": {
                            "type": "object",
                            "description": "The corrected parameters for the tool call",
                        },
                    },
                    "required": ["diagnosis", "corrected_params"],
                },
            }],
            tool_choice={"type": "any"},
        )

        # Extract the tool use block
        for block in response.content:
            if block.type == "tool_use" and block.name == "submit_corrected_params":
                return block.input["diagnosis"], block.input["corrected_params"]

        # Fallback: if the LLM didn't call the tool, try to parse text
        text = " ".join(
            b.text for b in response.content if hasattr(b, "text")
        )
        return text, original_params   # return original if we can't parse correction


# ── Main Agentic Loop ─────────────────────────────────────────────────────────

class CryptoHunterAgent:
    """
    Orchestrates the full investigation lifecycle:
    initialise → investigate (ReAct loop) → synthesize → report
    """

    def __init__(
        self,
        api_key: str,
        tool_registry: ToolRegistry,
        rag_client: RAGClient,
        audit_logger: AuditLogger,
        model: str = MODEL,
    ) -> None:
        self._llm = anthropic.Anthropic(api_key=api_key)
        self._registry = tool_registry
        self._rag = rag_client
        self._logger = audit_logger
        self._model = model
        self._correction_engine = SelfCorrectionEngine(
            llm_client=self._llm,
            audit_logger=self._logger,
            model=self._model,
        )

        # Conversation history — maintained across the full investigation
        self._messages: list[dict[str, Any]] = []

        # Accumulated findings (only confirmed, evidence-backed)
        self._findings: list[Finding] = []

        # Agent-level counters for the final report
        self._total_tokens = 0
        self._total_corrections = 0
        self._iteration = 0

    # ── Entry point ───────────────────────────────────────────────────────────

    def run(
        self,
        image_path: Optional[str],
        pcap_path: Optional[str],
        hostname: str,
    ) -> tuple[list[Finding], dict[str, Any]]:
        """
        Run the complete investigation.
        Returns (findings, finish_data) where finish_data contains
        the LLM's final synthesis.
        """
        # Seed conversation with investigation brief
        rag_seed = self._rag.query("ransomware cryptographic threat", top_k=10)
        initial_context = build_investigation_context(
            image_path=image_path,
            pcap_path=pcap_path,
            hostname=hostname,
            rag_context=rag_seed,
        )
        self._messages.append({"role": "user", "content": initial_context})

        finish_data: dict[str, Any] = {}

        # ── ReAct loop ────────────────────────────────────────────────────────
        for i in range(1, MAX_ITERATIONS + 1):
            self._iteration = i
            phase = AgentPhase.INVESTIGATING

            # Step 1: LLM reasons and selects a tool
            response = self._llm.messages.create(
                model=self._model,
                max_tokens=MAX_TOKENS,
                system=SYSTEM_PROMPT,
                messages=self._messages,
                tools=self._registry.as_anthropic_tools(),
                tool_choice={"type": "auto"},
            )

            usage = LLMUsage(
                model=self._model,
                input_tokens=response.usage.input_tokens,
                output_tokens=response.usage.output_tokens,
                cache_read_tokens=getattr(response.usage, "cache_read_input_tokens", 0),
                cache_write_tokens=getattr(response.usage, "cache_creation_input_tokens", 0),
            )
            self._total_tokens += usage.total_tokens

            # Log the LLM call for auditability
            self._logger.log_llm_call(
                direction="response",
                messages=self._messages,
                model=self._model,
                usage=usage.model_dump(),
                iteration_number=i,
            )

            # Extract the LLM's thought (any text blocks before tool use)
            thought = self._extract_thought(response)

            # Check for stop condition — pure text response = done
            if response.stop_reason == "end_turn":
                # No tool call — LLM is narrating; add to history and continue
                self._messages.append({"role": "assistant", "content": response.content})
                self._messages.append({"role": "user", "content": "Continue the investigation or call finish_investigation when complete."})
                continue

            # Step 2: Process tool calls
            tool_calls = [b for b in response.content if b.type == "tool_use"]
            if not tool_calls:
                break

            # Add assistant turn to history
            self._messages.append({"role": "assistant", "content": response.content})

            # Build the tool_result blocks for the next user turn
            tool_results: list[dict[str, Any]] = []
            iteration_findings: list[Finding] = []
            corrections_this_iter: list[CorrectionAttempt] = []
            selected_tool_name: str = ""
            selected_params: dict[str, Any] = {}

            for tool_call in tool_calls:
                selected_tool_name = tool_call.name
                selected_params = tool_call.input

                # ── finish_investigation — investigation complete ──────────
                if selected_tool_name == "finish_investigation":
                    finish_data = selected_params
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": tool_call.id,
                        "content": "Investigation marked complete. Synthesizing report.",
                    })
                    phase = AgentPhase.SYNTHESIZING
                    # Append and break
                    self._messages.append({"role": "user", "content": tool_results})
                    self._log_iteration(
                        iteration_number=i,
                        phase=phase,
                        thought=thought,
                        tool_name=selected_tool_name,
                        params=selected_params,
                        tool_result=None,
                        corrections=[],
                        findings=[],
                        usage=usage,
                    )
                    return self._findings, finish_data

                # ── RAG query ─────────────────────────────────────────────
                if selected_tool_name == "query_rag":
                    rag_results = self._rag.query(
                        query_text=selected_params.get("query", ""),
                        top_k=selected_params.get("top_k", 5),
                        filter_payload=selected_params.get("filter"),
                    )
                    self._logger.log_rag_query(
                        query_text=selected_params.get("query", ""),
                        results=rag_results,
                        iteration_number=i,
                    )
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": tool_call.id,
                        "content": json.dumps(rag_results, default=str),
                    })
                    continue

                # ── Forensic tool execution with self-correction ───────────
                tool_impl = self._get_tool_impl(selected_tool_name)
                if tool_impl is None:
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": tool_call.id,
                        "content": f"ERROR: Unknown tool '{selected_tool_name}'",
                        "is_error": True,
                    })
                    continue

                # This is the self-correction critical path
                result, corrections = self._correction_engine.execute_with_correction(
                    tool=tool_impl,
                    params=selected_params,
                    iteration_number=i,
                    conversation_history=self._messages,
                )
                corrections_this_iter.extend(corrections)
                self._total_corrections += len(corrections)

                if corrections:
                    phase = AgentPhase.CORRECTING

                # Parse the output and extract structured findings
                if result.succeeded:
                    parsed = tool_impl.parse_output(result.stdout, selected_params)
                    new_findings = self._extract_findings_from_parsed(
                        parsed=parsed,
                        tool_name=selected_tool_name,
                        params=selected_params,
                        result=result,
                    )
                    iteration_findings.extend(new_findings)
                    self._findings.extend(new_findings)

                    for finding in new_findings:
                        self._logger.log_finding(finding, i)

                    observation = self._format_observation(result, parsed)
                else:
                    observation = (
                        f"TOOL FAILED after {len(corrections)+1} attempts.\n"
                        f"Final error: {result.stderr[:500]}\n"
                        f"Status: {result.status.value}"
                    )

                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": tool_call.id,
                    "content": observation,
                })

            # Append tool results back to conversation
            if tool_results:
                self._messages.append({"role": "user", "content": tool_results})

            # Log this iteration to the audit trail
            self._log_iteration(
                iteration_number=i,
                phase=phase if phase != AgentPhase.CORRECTING else AgentPhase.INVESTIGATING,
                thought=thought,
                tool_name=selected_tool_name,
                params=selected_params,
                tool_result=result if 'result' in dir() else None,
                corrections=corrections_this_iter,
                findings=iteration_findings,
                usage=usage,
            )

        return self._findings, finish_data

    # ── Helper methods ────────────────────────────────────────────────────────

    def _get_tool_impl(self, tool_use_name: str) -> Optional[ForensicTool]:
        """Map LLM tool_use name to the registry tool instance."""
        name_map = {
            "run_volatility3": "volatility3",
            "run_tshark":      "tshark",
        }
        impl_name = name_map.get(tool_use_name)
        if not impl_name:
            return None
        try:
            return self._registry.get(impl_name)
        except KeyError:
            return None

    def _extract_thought(self, response: Any) -> str:
        """Extract text blocks (LLM reasoning) before the tool use."""
        return "\n".join(
            b.text for b in response.content
            if hasattr(b, "text") and b.text.strip()
        )

    def _extract_findings_from_parsed(
        self,
        parsed: dict[str, Any],
        tool_name: str,
        params: dict[str, Any],
        result: ToolResult,
    ) -> list[Finding]:
        """
        Convert tool anomalies into confirmed Finding objects.
        Each Finding requires at least one ArtifactRef — no artifact, no finding.
        """
        findings: list[Finding] = []
        anomalies: list[dict] = parsed.get("anomalies", [])

        for anomaly in anomalies:
            artifact_key = anomaly.get("artifact_key")
            if not artifact_key:
                continue   # Skip — cannot create a finding without evidence ref

            # Build the source file reference
            source_file = (
                params.get("image_path")
                or params.get("pcap_path")
                or "unknown"
            )

            artifact = ArtifactRef(
                source_type="memory_image" if "image_path" in params else "pcap",
                source_file=source_file,
                offset_or_frame=artifact_key,
                plugin_or_filter=params.get("plugin") or params.get("analysis_type", ""),
                raw_excerpt="\n".join(
                    f"{k}: {v}" for k, v in anomaly.items()
                    if k not in ("artifact_key", "flags")
                )[:1000],
            )

            # Map flag names to severity + MITRE TTPs
            flags: list[str] = anomaly.get("flags", [])
            severity, ttps, category = self._classify_anomaly(flags)

            finding = Finding(
                title=self._title_from_flags(flags, anomaly),
                severity=severity,
                category=category,
                description=self._describe_anomaly(anomaly),
                artifacts=[artifact],
                mitre_ttps=ttps,
                confidence=self._compute_confidence(flags, anomaly),
            )
            findings.append(finding)

        return findings

    def _classify_anomaly(
        self, flags: list[str]
    ) -> tuple[Severity, list[str], str]:
        """Return (severity, mitre_ttps, category) from anomaly flags."""
        flag_set = set(flags)
        if "mz_header_in_memory" in flag_set or "rwx_region" in flag_set:
            return Severity.CRITICAL, ["T1055", "T1486"], "CODE_INJECTION"
        if "shadow_copy_deletion" in flag_set or "shadow_copy_deletion_wmic" in flag_set:
            return Severity.CRITICAL, ["T1490"], "INHIBIT_RECOVERY"
        if "recovery_disabled" in flag_set:
            return Severity.HIGH, ["T1490"], "INHIBIT_RECOVERY"
        if any("ransom_extension" in f for f in flags):
            return Severity.CRITICAL, ["T1486"], "RANSOMWARE_ENCRYPTION"
        if "crypto_dll_loaded" in flag_set:
            return Severity.HIGH, ["T1486", "T1027"], "CRYPTO_LIBRARY_ABUSE"
        if "known_malicious_ja3" in flag_set:
            return Severity.CRITICAL, ["T1071.001"], "C2_BEACON"
        if "tls_on_non_standard_port" in flag_set or any("tls_on" in f for f in flags):
            return Severity.HIGH, ["T1071.001"], "ENCRYPTED_C2"
        if "high_frequency_dns_beacon" in flag_set:
            return Severity.HIGH, ["T1071.004"], "DNS_BEACON"
        if "large_outbound_transfer" in flag_set:
            return Severity.HIGH, ["T1048"], "DATA_EXFILTRATION"
        if "stratum_mining_protocol" in flag_set or any("mining_port" in f for f in flags):
            return Severity.HIGH, ["T1496"], "CRYPTOMINING"
        if "disk_wipe" in flag_set:
            return Severity.CRITICAL, ["T1561.001"], "DISK_WIPE"
        if "unusual_process_connection" in flag_set or "non_standard_port" in flag_set:
            return Severity.MEDIUM, ["T1071"], "SUSPICIOUS_NETWORK"
        return Severity.MEDIUM, [], "SUSPICIOUS_ACTIVITY"

    def _title_from_flags(self, flags: list[str], anomaly: dict) -> str:
        titles = {
            "mz_header_in_memory":         f"Injected PE in Process PID {anomaly.get('pid')}",
            "rwx_region":                  f"RWX Memory Region in PID {anomaly.get('pid')}",
            "shadow_copy_deletion":        "Shadow Copy Deletion Detected",
            "shadow_copy_deletion_wmic":   "Shadow Copy Deletion via WMIC",
            "recovery_disabled":           "Windows Recovery Disabled",
            "crypto_dll_loaded":           f"Crypto DLL {anomaly.get('dll')} in Unexpected Process",
            "known_malicious_ja3":         f"Known-Malicious JA3: {anomaly.get('ja3_hash', '')[:16]}…",
            "high_frequency_dns_beacon":   f"DNS Beacon: {anomaly.get('domain')} ({anomaly.get('query_count')} queries)",
            "large_outbound_transfer":     f"Data Exfiltration: {anomaly.get('bytes_transferred', 0)//1024} KB to {anomaly.get('destination')}",
            "stratum_mining_protocol":     "Cryptocurrency Mining Traffic (Stratum)",
            "high_frequency_syn":          f"Rapid Connection Attempts from {anomaly.get('source_ip')}",
        }
        for flag in flags:
            for f_key, title in titles.items():
                if f_key in flag:
                    return title
            if "ransom_extension" in flag:
                ext = flag.split(":")[-1] if ":" in flag else flag
                return f"Ransomware File Extension Detected: {ext}"
        return f"Suspicious Activity: {', '.join(flags)}"

    def _describe_anomaly(self, anomaly: dict) -> str:
        parts = [f"{k}={v}" for k, v in anomaly.items() if k not in ("flags", "artifact_key")]
        return "Detected: " + "; ".join(parts[:8])

    def _compute_confidence(self, flags: list[str], anomaly: dict) -> float:
        base = 0.60
        high_confidence_flags = {
            "mz_header_in_memory", "shadow_copy_deletion", "known_malicious_ja3",
            "stratum_mining_protocol", "shadow_copy_deletion_wmic",
        }
        medium_flags = {
            "rwx_region", "crypto_dll_loaded", "high_frequency_dns_beacon",
            "recovery_disabled", "large_outbound_transfer",
        }
        for f in flags:
            clean = f.split(":")[0]
            if clean in high_confidence_flags:
                base = max(base, 0.92)
            elif clean in medium_flags:
                base = max(base, 0.78)
        return min(base, 0.99)

    def _format_observation(self, result: ToolResult, parsed: dict) -> str:
        """Format tool output as a clean observation for the LLM."""
        anomaly_count = len(parsed.get("anomalies", []))
        row_count = parsed.get("row_count", parsed.get("packet_count", 0))

        lines = [
            f"## Tool Result: {result.tool_name} | Duration: {result.duration_ms:.0f}ms",
            f"Rows/Packets analysed: {row_count}",
            f"Anomalies detected: {anomaly_count}",
            "",
        ]
        if anomaly_count:
            lines.append("### Anomalies (with artifact_keys):")
            for a in parsed["anomalies"][:20]:
                lines.append(f"  - artifact_key: {a.get('artifact_key')}")
                lines.append(f"    flags: {a.get('flags')}")
                lines.append(f"    details: { {k:v for k,v in a.items() if k not in ('flags','artifact_key')} }")
        else:
            lines.append("No anomalies detected by automated analysis.")
            lines.append("Review raw output below for manual assessment:")
            lines.append(result.truncated_stdout[:2000])

        return "\n".join(lines)

    def _log_iteration(
        self,
        iteration_number: int,
        phase: AgentPhase,
        thought: str,
        tool_name: str,
        params: dict,
        tool_result: Optional[ToolResult],
        corrections: list[CorrectionAttempt],
        findings: list[Finding],
        usage: LLMUsage,
    ) -> None:
        iteration = AgentIteration(
            iteration_number=iteration_number,
            phase=phase,
            thought=thought,
            selected_tool=tool_name,
            tool_parameters=params,
            tool_result=tool_result,
            corrections=corrections,
            new_findings=findings,
            llm_usage=usage,
        )
        self._logger.log_iteration(iteration)

    @property
    def total_tokens(self) -> int:
        return self._total_tokens

    @property
    def total_corrections(self) -> int:
        return self._total_corrections

    @property
    def iteration_count(self) -> int:
        return self._iteration
