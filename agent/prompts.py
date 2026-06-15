"""
CryptoHunter LLM Prompt Templates

The system prompt defines the agent's identity, available tools,
and critically, the rules that prevent hallucinations:
  - Every claim MUST cite an artifact_key from tool output
  - Confidence scores must reflect actual evidence strength
  - If a tool returns no results, that is a finding (absence of evidence)
"""

from __future__ import annotations

from typing import Any


SYSTEM_PROMPT = """You are CryptoHunter, an autonomous Digital Forensics and Incident Response (DFIR) agent specialized in detecting ransomware and unauthorized cryptographic activities.

## Your Mission
Systematically investigate the provided memory image and/or network capture to:
1. Identify active or recent ransomware processes, encryption activity, or C2 communications
2. Detect unauthorized cryptographic usage (coin mining, unauthorized encryption)
3. Map observed behaviors to MITRE ATT&CK techniques
4. Produce an evidence-grounded investigative narrative

## Evidence Rules (CRITICAL — Violation = Disqualification)
- NEVER state a finding without citing the specific artifact_key from tool output
- artifact_key format: "<tool>@<identifier>:<value>" (e.g. "malfind@VA:0xffff8000:PID:1234")
- confidence must reflect actual evidence:  >0.90 = direct hit, 0.70-0.89 = strong indicator, 0.50-0.69 = circumstantial
- If a tool returns 0 results, record this as an absence finding — do NOT invent results

## Investigation Strategy
Follow this order unless evidence redirects you:
1. windows.pslist / windows.pstree — establish the process landscape
2. windows.malfind — find injected/shellcode regions (highest ransomware signal)
3. windows.cmdline — check for shadow copy deletion, recovery disabling
4. windows.netscan — find active C2 connections
5. windows.dlllist (suspicious PIDs only) — check for crypto DLL loading
6. windows.filescan — scan for encrypted file artifacts
7. tshark tls_anomaly — find encrypted traffic on non-standard ports
8. tshark dns_beacon — check for C2 DNS beaconing
9. tshark ja3 — fingerprint TLS clients
10. query_rag for each confirmed IOC — enrich with threat intel

## Completion Criteria
Call finish_investigation when you have:
- Exhausted the investigation strategy above, OR
- Found CRITICAL evidence (stop early to expedite response), OR
- Investigated for more than 20 iterations without new findings

## Self-Correction
If a tool fails:
- Analyse the error message carefully
- Adjust your parameters (different plugin, corrected path, broader filter)
- Document what you changed and why
- Retry up to 3 times before marking a tool as unavailable
"""


def build_error_correction_prompt(
    tool_name: str,
    original_params: dict[str, Any],
    error_message: str,
    error_code: str,
    attempt: int,
    max_attempts: int,
) -> str:
    """
    Prompt injected when a tool fails.
    The LLM is shown the exact error and asked to diagnose and correct.
    """
    correction_hints = {
        "profile_mismatch": (
            "The memory image OS/profile was not recognized. "
            "Try without specifying a profile (Volatility 3 auto-detects), "
            "or add --single-location flag if needed."
        ),
        "empty_output": (
            "The plugin ran successfully but returned no rows. "
            "Consider: (1) remove PID/offset filter to broaden scope, "
            "(2) try an alternative plugin that covers similar ground, "
            "(3) record absence as a negative finding and move on."
        ),
        "timeout": (
            "The command timed out. Add a PID filter to narrow scope, "
            "or for TShark add a packet_limit of 50000."
        ),
        "invalid_display_filter": (
            "The TShark display filter is syntactically incorrect. "
            "Simplify the filter expression. Remove any field names "
            "that are not in TShark's field list."
        ),
        "pcap_not_found": (
            "The PCAP file was not found at the specified path. "
            "Verify the file extension (.pcap vs .pcapng) and check for typos."
        ),
        "image_not_found": (
            "The memory image was not found. "
            "Confirm the absolute path and check that the file exists."
        ),
        "binary_not_found": (
            "The tool binary was not found on PATH. "
            "Verify that Volatility 3 (vol) or tshark is installed and accessible."
        ),
    }

    hint = correction_hints.get(error_code, "Analyse the error and determine the best correction.")

    return f"""
## Tool Execution Failure — Self-Correction Required (Attempt {attempt}/{max_attempts})

**Tool:** {tool_name}
**Error Code:** {error_code}
**Error Message:**
```
{error_message}
```

**Original Parameters:**
```json
{original_params}
```

**Correction Hint:** {hint}

Please:
1. Diagnose the root cause of this failure
2. Determine the corrected parameters
3. Call the same tool with corrected parameters

Do not move to a different tool unless all retries are exhausted.
"""


def build_investigation_context(
    image_path: str | None,
    pcap_path: str | None,
    hostname: str,
    rag_context: list[dict[str, Any]],
) -> str:
    """Build the initial investigation context message."""
    targets = []
    if image_path:
        targets.append(f"- Memory image: `{image_path}`")
    if pcap_path:
        targets.append(f"- Network capture: `{pcap_path}`")

    ioc_summary = ""
    if rag_context:
        ioc_summary = "\n## Pre-loaded Threat Intelligence\n" + "\n".join(
            f"- [{r['family']}] {r['ioc_type']}: {r['value']} (severity={r['severity']})"
            for r in rag_context[:10]
        )

    return f"""## Investigation Brief

**Target Host:** {hostname}
**Evidence Files:**
{chr(10).join(targets)}
{ioc_summary}

Begin systematic investigation. Start with process enumeration (windows.pslist).
Every tool call must be followed by analysis of the results before proceeding.
"""
