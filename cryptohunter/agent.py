"""
CryptoHunter — Core Agentic Loop
=================================

Execution flow per iteration
─────────────────────────────
1. Claude is called with the full conversation history + tool definitions.
2. If stop_reason == "tool_use", every requested tool is dispatched through
   _execute_with_self_correction().
3. Self-correction loop:
     a. Run the tool.
     b. On failure: build a focused correction prompt from the error,
        call Claude with max_tokens=1024 to get corrected parameters,
        retry up to MAX_TOOL_RETRIES times.
     c. Every attempt (pass or fail) is recorded in the JSONL audit log.
4. Tool results are fed back as user-role messages to continue the loop.
5. When Claude calls finalize_investigation, the narrative is assembled and
   pushed to Jira; the loop exits.

Hackathon criteria addressed
─────────────────────────────
• Self-Correction   → _execute_with_self_correction() + CORRECTION_SYSTEM_PROMPT
• Traceable Accuracy → record_finding schema enforces minItems:1 artifacts
• Analytical Reasoning → SYSTEM_PROMPT guides structured investigation phases
• Auditability      → AuditLogger writes every event to a JSONL file
"""

import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

import anthropic

from .analysis.narrative import build_narrative
from .audit.logger import AuditLogger
from .config import (
    ANTHROPIC_API_KEY,
    LLM_MAX_TOKENS,
    LLM_MODEL,
    MAX_AGENT_ITERATIONS,
    MAX_TOOL_RETRIES,
)
from .integrations.jira import create_jira_ticket
from .rag.qdrant_store import ThreatIntelStore
from .tools.forensic_tools import (
    ToolResult,
    classify_volatility_error,
    run_tshark,
    run_volatility,
)
from .tools.parsers import (
    flag_suspicious_connections,
    parse_cmdline,
    parse_malfind,
    parse_netscan,
    parse_pslist,
    parse_tshark_fields,
)
from .tools.tool_registry import TOOL_DEFINITIONS

# ── Prompts ────────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are CryptoHunter, an elite autonomous Digital Forensics and Incident \
Response (DFIR) agent deployed on a SANS SIFT Workstation.

MISSION
Your task is to analyse a memory dump and (optionally) a network capture to determine \
whether the system was compromised by ransomware, a cryptominer, or unauthorised \
cryptographic/C2 activity.

MANDATORY OPERATING RULES
1. TRACEABLE ACCURACY
   Every finding you record MUST cite at least one specific, observed artifact:
   a memory offset, PCAP frame number, process PID, file path, or hash.
   Never claim something is malicious without a concrete artifact reference.
   If evidence is ambiguous, say so — low-confidence findings are acceptable,
   but fabricated ones are not.

2. SELF-CORRECTION
   If a tool call returns a non-zero exit code or an error in stderr, you MUST:
     • Read the error carefully.
     • Diagnose the root cause (wrong plugin name, bad path, syntax error, etc.).
     • Retry with corrected parameters.
   Do not give up on a tool after one failure — retry at least once.

3. STRUCTURED INVESTIGATION PHASES
   Follow this sequence (adapt as evidence dictates):
     Phase 1 — Process enumeration  : pslist / psscan
     Phase 2 — Memory anomalies     : malfind (injected regions, RWX no-backing-file)
     Phase 3 — Network state        : netscan / netstat
     Phase 4 — Command lines        : cmdline (look for shadow deletion, bcdedit, etc.)
     Phase 5 — Network capture      : tshark (TLS anomalies, beaconing, exfil patterns)
     Phase 6 — Threat intelligence  : query_threat_intelligence to contextualise findings
     Phase 7 — Record findings      : record_finding for every confirmed IOC
     Phase 8 — Finalise             : finalize_investigation

4. MITRE ATT&CK MAPPING
   Map every finding to at least one ATT&CK technique ID.

5. NO HALLUCINATIONS
   If you have no tool output supporting a claim, do not make the claim.
   "Insufficient evidence" is a valid and preferred conclusion over an invented one.

Begin by stating your analysis plan, then immediately start Phase 1."""


# Focused system prompt used only for the self-correction mini-calls.
# Smaller model context → cheaper and faster retry loops.
CORRECTION_SYSTEM_PROMPT = """You are a forensic CLI expert. \
Given a failed tool invocation and its error output, respond with ONLY a \
corrected JSON object that can be used as the new tool input. \
Output raw JSON only — no markdown fences, no explanation."""

# Template filled per retry attempt and fed back to the correction LLM.
CORRECTION_USER_TEMPLATE = """\
A forensic tool call failed. Analyse the error and return a corrected input JSON.

TOOL NAME: {tool_name}
ORIGINAL INPUT:
{original_input}

EXECUTION RESULT:
EXIT CODE : {exit_code}
STDERR    : {stderr}
ERROR CLASS: {error_class}

COMMON FIXES:
- profile_mismatch      → try a different plugin or add "–-single-location" to extra_args
- missing_symbol_table  → use a simpler plugin that does not need ISF symbols
- file_not_found        → verify the path is exactly as provided in the session context
- permission_error      → cannot fix autonomously; return original input unchanged
- timeout               → add "--single-location" to limit scope

Return a corrected JSON object for the tool input. JSON only, no explanation."""


# ── Agent class ────────────────────────────────────────────────────────────────

class CryptoHunterAgent:
    """
    Autonomous DFIR agent driven by Claude tool_use.

    Parameters
    ----------
    memory_path : str
        Absolute path to the memory dump file on the SIFT workstation.
    pcap_path : str, optional
        Absolute path to the PCAP/PCAPNG network capture.
    session_id : str, optional
        Human-readable case identifier; auto-generated if omitted.
    """

    def __init__(
        self,
        memory_path: str,
        pcap_path: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> None:
        self.memory_path = memory_path
        self.pcap_path = pcap_path
        self.session_id = session_id or str(uuid.uuid4())[:8]

        self._client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
        self._audit = AuditLogger(session_id=self.session_id)
        self._intel = ThreatIntelStore()

        # Mutable state updated throughout the loop
        self._messages: List[Dict[str, Any]] = []
        self._findings: List[Dict[str, Any]] = []
        self._narrative: Optional[Dict[str, Any]] = None

    # ──────────────────────────────────────────────────────────────────────────
    # Tool dispatch
    # ──────────────────────────────────────────────────────────────────────────

    def _dispatch(self, tool_name: str, tool_input: Dict) -> Tuple[str, bool]:
        """Route a tool call to its handler. Returns (result_text, success)."""
        dispatch_table = {
            "run_volatility_plugin":    self._handle_volatility,
            "run_tshark_analysis":      self._handle_tshark,
            "query_threat_intelligence": self._handle_rag,
            "record_finding":           self._handle_record_finding,
            "finalize_investigation":   self._handle_finalize,
        }
        handler = dispatch_table.get(tool_name)
        if handler is None:
            return f"ERROR: Unknown tool '{tool_name}'", False
        return handler(tool_input)

    # ── Volatility handler ─────────────────────────────────────────────────────

    def _handle_volatility(self, inp: Dict) -> Tuple[str, bool]:
        plugin = inp.get("plugin", "")
        pid = inp.get("pid")
        extra = inp.get("extra_args") or []

        try:
            result: ToolResult = run_volatility(
                memory_path=self.memory_path,
                plugin=plugin,
                extra_args=extra or None,
                pid=int(pid) if pid is not None else None,
            )
        except ValueError as exc:
            return f"VALIDATION_ERROR: {exc}", False

        self._audit.log_tool_call(
            tool_name=f"volatility:{plugin}",
            tool_input=inp,
            tool_output=result.stdout,
            exit_code=result.exit_code,
            stderr=result.stderr,
            duration_ms=result.duration_ms,
        )

        # Parse structured artifacts and append them to the LLM output so it
        # can cite exact offsets without rephrasing raw text.
        parsed = self._parse_vol(plugin, result.stdout)
        output = result.to_llm_string()
        if parsed:
            output += (
                f"\n\nPARSED_ARTIFACTS ({len(parsed)} records — "
                f"cite these values verbatim in findings):\n"
                + json.dumps(parsed[:25], indent=2)
            )
        return output, result.success

    def _parse_vol(self, plugin: str, stdout: str) -> List[Dict]:
        pl = plugin.lower()
        if "malfind" in pl:
            return parse_malfind(stdout)
        if "netscan" in pl or "netstat" in pl:
            records = parse_netscan(stdout)
            suspicious = flag_suspicious_connections(records)
            if suspicious:
                # flag_suspicious_connections returns new dicts; merge back into originals
                susp_by_offset = {r["memory_offset"]: r for r in suspicious}
                for r in records:
                    if r["memory_offset"] in susp_by_offset:
                        r.update(susp_by_offset[r["memory_offset"]])
                        r["flagged"] = True
            return records
        if "pslist" in pl or "psscan" in pl:
            return parse_pslist(stdout)
        if "cmdline" in pl:
            return parse_cmdline(stdout)
        return []

    # ── TShark handler ─────────────────────────────────────────────────────────

    def _handle_tshark(self, inp: Dict) -> Tuple[str, bool]:
        if not self.pcap_path:
            return "ERROR: No PCAP file was provided for this investigation.", False

        try:
            result: ToolResult = run_tshark(
                pcap_path=self.pcap_path,
                display_filter=inp.get("display_filter"),
                fields=inp.get("fields"),
                output_format=inp.get("output_format", "text"),
                statistics=inp.get("statistics"),
            )
        except ValueError as exc:
            return f"VALIDATION_ERROR: {exc}", False

        self._audit.log_tool_call(
            tool_name="tshark",
            tool_input=inp,
            tool_output=result.stdout,
            exit_code=result.exit_code,
            stderr=result.stderr,
            duration_ms=result.duration_ms,
        )

        output = result.to_llm_string()

        # Parse field-mode output for frame-level artifact citations
        if inp.get("output_format") == "fields" and inp.get("fields"):
            parsed = parse_tshark_fields(result.stdout, inp["fields"])
            if parsed:
                output += (
                    f"\n\nPARSED_FRAMES ({len(parsed)} frames — "
                    f"cite frame.number values in findings):\n"
                    + json.dumps(parsed[:30], indent=2)
                )
        return output, result.success

    # ── RAG handler ────────────────────────────────────────────────────────────

    def _handle_rag(self, inp: Dict) -> Tuple[str, bool]:
        query = inp.get("query", "")
        top_k = int(inp.get("top_k", 5))
        results = self._intel.query(query, top_k=top_k)

        self._audit.log_tool_call(
            tool_name="rag_query",
            tool_input=inp,
            tool_output=json.dumps(results),
            exit_code=0,
            stderr="",
            duration_ms=0,
        )

        if not results:
            return "No matching threat intelligence found.", True

        lines = [f"Found {len(results)} relevant IOC(s):\n"]
        for r in results:
            lines.append(
                f"[{r['ioc_id']}] {r['threat_family']} | score={r.get('similarity_score', 0):.2f}\n"
                f"  Value     : {r['value']}\n"
                f"  Severity  : {r['severity']}\n"
                f"  MITRE     : {', '.join(r.get('mitre_techniques', []))}\n"
                f"  Context   : {r['description']}\n"
            )
        return "\n".join(lines), True

    # ── Record finding handler ─────────────────────────────────────────────────

    def _handle_record_finding(self, inp: Dict) -> Tuple[str, bool]:
        fid = str(uuid.uuid4())[:8]
        finding = {"finding_id": fid, **inp}
        self._findings.append(finding)
        self._audit.log_finding(finding)
        artifact_count = len(inp.get("artifacts", []))
        return (
            f"Finding recorded.\n"
            f"  ID       : {fid}\n"
            f"  Title    : {inp.get('title')}\n"
            f"  Severity : {inp.get('severity')}\n"
            f"  Artifacts: {artifact_count} citation(s)",
            True,
        )

    # ── Finalise handler ───────────────────────────────────────────────────────

    def _handle_finalize(self, inp: Dict) -> Tuple[str, bool]:
        self._narrative = build_narrative(
            session_id=self.session_id,
            findings=self._findings,
            executive_summary=inp.get("executive_summary", ""),
            incident_classification=inp.get("incident_classification", "Inconclusive"),
            confidence_level=inp.get("confidence_level", "LOW"),
            recommended_actions=inp.get("recommended_actions", []),
            audit_log_path=str(self._audit.log_path),
            token_stats=self._audit.token_stats,
        )

        jira_result: Dict[str, Any] = {"status": "skipped"}
        if inp.get("create_jira_ticket", True):
            jira_result = create_jira_ticket(self._narrative)

        self._narrative["jira"] = jira_result

        ticket_info = (
            f"{jira_result.get('ticket_key')} — {jira_result.get('ticket_url')}"
            if jira_result.get("status") == "created"
            else jira_result.get("status", "N/A")
        )

        return (
            f"Investigation finalised.\n"
            f"  Classification : {self._narrative['incident_classification']}\n"
            f"  Confidence     : {self._narrative['confidence_level']}\n"
            f"  Total findings : {len(self._findings)}\n"
            f"  Jira ticket    : {ticket_info}\n"
            f"  Audit log      : {self._audit.log_path}",
            True,
        )

    # ──────────────────────────────────────────────────────────────────────────
    # Self-correction engine
    # ──────────────────────────────────────────────────────────────────────────

    def _execute_with_self_correction(
        self,
        tool_name: str,
        original_input: Dict,
    ) -> str:
        """
        Execute a tool; on failure, ask Claude to diagnose and correct it.

        Hackathon criterion: Self-Correction
        ─────────────────────────────────────
        Attempt 0: execute original input.
        Attempt 1…MAX_TOOL_RETRIES-1:
          • Build CORRECTION_USER_TEMPLATE from error context.
          • Call Claude (mini call, 1024 tokens) for a corrected input JSON.
          • Log the retry in the JSONL audit trail.
          • Execute corrected input.
        If all attempts fail, return the last error string so Claude can
        decide whether to skip or escalate.
        """
        current_input = original_input

        for attempt in range(MAX_TOOL_RETRIES):
            result_str, success = self._dispatch(tool_name, current_input)

            if success:
                if attempt > 0:
                    # Log the successful recovery
                    self._audit.log_tool_retry(
                        tool_name=tool_name,
                        attempt=attempt,
                        reason="SUCCESS after self-correction",
                        original_input=original_input,
                        corrected_input=current_input,
                    )
                return result_str

            # ── Last attempt — return the error to Claude ──────────────────────
            if attempt == MAX_TOOL_RETRIES - 1:
                self._audit.log_tool_retry(
                    tool_name=tool_name,
                    attempt=attempt,
                    reason=f"EXHAUSTED {MAX_TOOL_RETRIES} attempts — returning error",
                    original_input=original_input,
                    corrected_input=current_input,
                )
                return (
                    f"TOOL_EXHAUSTED: {tool_name} failed after "
                    f"{MAX_TOOL_RETRIES} attempts.\n"
                    f"Final output:\n{result_str[:2000]}"
                )

            # ── Build self-correction prompt ────────────────────────────────────
            error_class = "unknown"
            stderr_output = _extract_section(result_str, "STDERR:")

            if tool_name == "run_volatility_plugin":
                # Reconstruct a minimal ToolResult-like object to classify the error
                class _FakeResult:
                    stdout = result_str
                    stderr = stderr_output
                error_class = classify_volatility_error(_FakeResult()) or "unknown"

            # Heuristic for generic timeouts if not caught by tool-specific classifiers
            if (
                "timeout" in stderr_output.lower()
                or "deadline" in stderr_output.lower()
            ):
                error_class = "timeout"

            correction_prompt = CORRECTION_USER_TEMPLATE.format(
                tool_name=tool_name,
                original_input=json.dumps(current_input, indent=2),
                exit_code=_extract_field(result_str, "EXIT_CODE:"),
                stderr=stderr_output[:600],
                error_class=error_class,
            )

            # ── Focused mini LLM call for correction ───────────────────────────
            try:
                correction_resp = self._client.messages.create(
                    model=LLM_MODEL,
                    max_tokens=1024,
                    system=CORRECTION_SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": correction_prompt}],
                )
                self._audit.log_llm_call(
                    model=LLM_MODEL,
                    input_tokens=correction_resp.usage.input_tokens,
                    output_tokens=correction_resp.usage.output_tokens,
                    stop_reason=correction_resp.stop_reason,
                )

                raw = correction_resp.content[0].text.strip()
                # Strip markdown fences if Claude wrapped the JSON anyway
                if "```" in raw:
                    raw = raw.split("```")[1]
                    if raw.startswith("json"):
                        raw = raw[4:]
                corrected_input = json.loads(raw.strip())

            except (json.JSONDecodeError, IndexError, Exception) as exc:
                # Cannot parse correction → abort retry loop
                return (
                    f"SELF_CORRECTION_PARSE_FAILURE: {exc}\n"
                    f"Last tool error:\n{result_str[:1000]}"
                )

            # Log the retry before executing corrected input
            self._audit.log_tool_retry(
                tool_name=tool_name,
                attempt=attempt + 1,
                reason=f"Self-correction (error_class={error_class})",
                original_input=current_input,
                corrected_input=corrected_input,
            )
            current_input = corrected_input

        # Unreachable, but satisfies the type checker
        return result_str  # type: ignore[return-value]

    # ──────────────────────────────────────────────────────────────────────────
    # Main agentic loop
    # ──────────────────────────────────────────────────────────────────────────

    def run(self) -> Dict[str, Any]:
        """
        Execute the full autonomous DFIR investigation.

        Returns the final narrative dict (also accessible via self._narrative).
        The JSONL audit log is always written, even if the run is interrupted.
        """
        context = {
            "memory_path": self.memory_path,
            "pcap_path": self.pcap_path or "not_provided",
            "session_id": self.session_id,
            "model": LLM_MODEL,
        }
        self._audit.log_session_start(context)

        initial_message = (
            "Begin forensic investigation.\n\n"
            "EVIDENCE FILES\n"
            f"  Memory dump     : {self.memory_path}\n"
            f"  Network capture : {self.pcap_path or 'Not provided'}\n\n"
            "Objective: Determine if this system was compromised by ransomware or "
            "exhibited unauthorised cryptographic / C2 activity.  "
            "Provide a complete analysis with artifact-cited findings and a final "
            "incident classification.\n\n"
            "Start with your investigation plan, then execute Phase 1."
        )
        self._messages = [{"role": "user", "content": initial_message}]

        iteration = 0
        investigation_complete = False

        try:
            while iteration < MAX_AGENT_ITERATIONS and not investigation_complete:
                iteration = self._audit.next_iteration()

                # ── LLM reasoning step ─────────────────────────────────────────
                # The system prompt is marked for prompt caching to reduce cost
                # on subsequent iterations (Anthropic ephemeral cache, 5-min TTL).
                response = self._client.messages.create(
                    model=LLM_MODEL,
                    max_tokens=LLM_MAX_TOKENS,
                    system=[
                        {
                            "type": "text",
                            "text": SYSTEM_PROMPT,
                            "cache_control": {"type": "ephemeral"},
                        }
                    ],
                    tools=TOOL_DEFINITIONS,
                    messages=self._messages,
                )

                self._audit.log_llm_call(
                    model=LLM_MODEL,
                    input_tokens=response.usage.input_tokens,
                    output_tokens=response.usage.output_tokens,
                    stop_reason=response.stop_reason,
                    iteration=iteration,
                )

                # Append assistant turn to conversation history
                self._messages.append(
                    {"role": "assistant", "content": response.content}
                )

                # ── Stop-reason: natural end_turn ──────────────────────────────
                if response.stop_reason == "end_turn":
                    if not self._narrative:
                        # Claude stopped without finalising — nudge it
                        self._messages.append({
                            "role": "user",
                            "content": (
                                "You have not yet called finalize_investigation. "
                                "Please synthesise your findings now and call that tool."
                            ),
                        })
                        continue
                    break

                # ── Stop-reason: tool_use ──────────────────────────────────────
                if response.stop_reason != "tool_use":
                    # Unexpected stop reason — exit gracefully
                    break

                tool_results: List[Dict[str, Any]] = []

                for block in response.content:
                    if block.type != "tool_use":
                        continue

                    tool_name = block.name
                    tool_input = block.input
                    tool_use_id = block.id

                    # Execute with autonomous self-correction
                    result_text = self._execute_with_self_correction(
                        tool_name=tool_name,
                        original_input=tool_input,
                    )

                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": result_text,
                    })

                    # Check if the investigation is complete
                    if tool_name == "finalize_investigation" and self._narrative:
                        investigation_complete = True

                # Feed all tool results back in a single user turn
                self._messages.append({"role": "user", "content": tool_results})

        except KeyboardInterrupt:
            print("\n[CryptoHunter] Interrupted — saving partial audit log.")

        finally:
            summary = {
                "iterations_completed": iteration,
                "total_findings": len(self._findings),
                "status": "complete" if self._narrative else "interrupted",
                **self._audit.token_stats,
            }
            self._audit.log_session_end(summary)

        return self._narrative or {
            "schema_version": "1.0",
            "session_id": self.session_id,
            "status": "incomplete",
            "findings": self._findings,
            "audit_log_path": str(self._audit.log_path),
            "token_stats": self._audit.token_stats,
        }


# ── Private helpers ────────────────────────────────────────────────────────────

def _extract_field(text: str, label: str) -> str:
    """Pull the value after a label on the same line, e.g. 'EXIT_CODE: 1' → '1'."""
    for line in text.splitlines():
        if line.startswith(label):
            return line.split(":", 1)[1].strip()
    return "unknown"


def _extract_section(text: str, marker: str) -> str:
    """Return everything after the first occurrence of marker."""
    idx = text.find(marker)
    if idx == -1:
        return ""
    return text[idx + len(marker):].strip()
