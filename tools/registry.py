"""
Tool Registry — maps tool names (as the LLM knows them) to live instances.
Also exposes the Anthropic tool_use schema for each tool so Claude can call them.
"""

from __future__ import annotations

from typing import Any

from tools.base import ForensicTool
from tools.volatility import Volatility3Tool
from tools.tshark import TSharkTool


class ToolRegistry:
    """Central registry of all available forensic tools."""

    def __init__(
        self,
        vol_binary: str = "vol",
        tshark_binary: str = "tshark",
    ) -> None:
        self._tools: dict[str, ForensicTool] = {
            "volatility3": Volatility3Tool(vol_binary=vol_binary),
            "tshark":      TSharkTool(tshark_binary=tshark_binary),
        }

    def get(self, name: str) -> ForensicTool:
        if name not in self._tools:
            raise KeyError(f"Unknown tool: {name!r}. Available: {list(self._tools)}")
        return self._tools[name]

    def all_tools(self) -> list[ForensicTool]:
        return list(self._tools.values())

    def as_anthropic_tools(self) -> list[dict[str, Any]]:
        """
        Return the tool list in the Anthropic tool_use format.
        Claude uses these definitions to decide which tool to call and
        what parameters to supply — the schema is the contract.
        """
        return [
            {
                "name": "run_volatility3",
                "description": (
                    "Execute a Volatility 3 plugin against a memory image. "
                    "Use for: injected code (malfind), network connections (netscan), "
                    "process analysis (pslist/pstree/cmdline), DLL inspection (dlllist), "
                    "file artifacts (filescan), registry IOCs (registry.printkey), "
                    "credential theft (hashdump)."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "image_path":  {"type": "string",  "description": "Absolute path to memory image file"},
                        "plugin":      {"type": "string",  "description": "Volatility 3 plugin name, e.g. windows.malfind"},
                        "pid":         {"type": "integer", "description": "Optional: filter to specific PID"},
                        "offset":      {"type": "string",  "description": "Optional: hex offset for offset-based plugins"},
                        "key":         {"type": "string",  "description": "Optional: registry key for printkey plugin"},
                        "extra_args":  {"type": "array",   "items": {"type": "string"}, "description": "Optional extra CLI args"},
                    },
                    "required": ["image_path", "plugin"],
                },
            },
            {
                "name": "run_tshark",
                "description": (
                    "Analyse a PCAP/PCAPNG file with TShark. "
                    "analysis_type options: tls_anomaly, dns_beacon, data_exfil, mining, ja3, high_freq, raw_filter. "
                    "Use raw_filter with a custom display_filter for ad-hoc queries."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "pcap_path":       {"type": "string", "description": "Absolute path to pcap/pcapng file"},
                        "analysis_type":   {
                            "type": "string",
                            "enum": ["tls_anomaly", "dns_beacon", "data_exfil", "mining", "ja3", "high_freq", "raw_filter"],
                        },
                        "display_filter":  {"type": "string", "description": "Wireshark display filter (for raw_filter mode)"},
                        "packet_limit":    {"type": "integer", "description": "Optional: limit to N packets (use when retrying timeouts)"},
                    },
                    "required": ["pcap_path", "analysis_type"],
                },
            },
            {
                "name": "query_rag",
                "description": (
                    "Query the Qdrant RAG store for known ransomware indicators, "
                    "cryptographic signatures, or threat actor TTPs. "
                    "Returns the top matching IOC records with similarity scores."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "query":    {"type": "string", "description": "Natural language or IOC string to search for"},
                        "top_k":   {"type": "integer", "description": "Number of results (default 5)"},
                        "filter":  {"type": "object",  "description": "Optional Qdrant filter dict"},
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "finish_investigation",
                "description": (
                    "Signal that the investigation is complete. "
                    "Provide the final list of confirmed findings and a synthesis of the attack chain. "
                    "Only call this when you have sufficient evidence to support your conclusions."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "findings_summary": {
                            "type": "string",
                            "description": "Concise synthesis of all confirmed findings and the overall attack narrative",
                        },
                        "overall_severity": {
                            "type": "string",
                            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        },
                        "recommended_actions": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                    },
                    "required": ["findings_summary", "overall_severity", "recommended_actions"],
                },
            },
        ]
