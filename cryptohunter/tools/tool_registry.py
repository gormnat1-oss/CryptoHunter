"""
Tool schemas for the Anthropic tool_use API.

These are the "function signatures" Claude sees and can invoke.
The schema is deliberately strict: required fields enforce artifact citations,
enum constraints prevent plugin injection, and minItems:1 on artifacts
ensures the LLM cannot record a finding without evidence.
"""
from typing import Any, Dict, List

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    # ── 1. Volatility 3 ─────────────────────────────────────────────────────────
    {
        "name": "run_volatility_plugin",
        "description": (
            "Execute a Volatility 3 plugin against the memory image. "
            "Returns raw output including memory offsets and EPROCESS addresses that "
            "MUST be cited verbatim in any finding you record. "
            "If the call fails you WILL receive the error — analyse it and retry "
            "with corrected parameters before giving up."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "plugin": {
                    "type": "string",
                    "description": "Fully-qualified Volatility 3 plugin name.",
                    "enum": [
                        "windows.malfind.Malfind",
                        "windows.netscan.NetScan",
                        "windows.netstat.NetStat",
                        "windows.pslist.PsList",
                        "windows.pstree.PsTree",
                        "windows.psscan.PsScan",
                        "windows.cmdline.CmdLine",
                        "windows.dlllist.DllList",
                        "windows.handles.Handles",
                        "windows.filescan.FileScan",
                        "windows.modules.Modules",
                        "windows.vadinfo.VadInfo",
                        "windows.registry.hivelist.HiveList",
                        "windows.ssdt.SSDT",
                        "windows.driverirp.DriverIrp",
                        "linux.pslist.PsList",
                        "linux.bash.Bash",
                        "linux.netstat.Netstat",
                        "linux.lsof.Lsof",
                        "linux.malfind.Malfind",
                    ],
                },
                "pid": {
                    "type": "integer",
                    "description": "Optional: restrict output to this process ID.",
                },
                "extra_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional: additional plugin-specific flags as separate strings.",
                },
            },
            "required": ["plugin"],
        },
    },

    # ── 2. TShark ───────────────────────────────────────────────────────────────
    {
        "name": "run_tshark_analysis",
        "description": (
            "Analyse a PCAP/PCAPNG file with TShark. "
            "Use display filters to isolate TLS, beaconing, or anomalous traffic. "
            "Always include 'frame.number' in the fields list so findings can be "
            "cited by exact frame number."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "display_filter": {
                    "type": "string",
                    "description": "Wireshark display filter, e.g. 'tls.handshake.type == 1'.",
                },
                "fields": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Fields to extract with -T fields. "
                        "Include 'frame.number' as the first field for traceability."
                    ),
                },
                "output_format": {
                    "type": "string",
                    "enum": ["text", "json", "fields"],
                    "description": "Use 'fields' together with the fields array for structured extraction.",
                },
                "statistics": {
                    "type": "string",
                    "description": "TShark -z statistics string, e.g. 'io.stat,1' or 'conv,tcp'.",
                },
            },
            "required": [],
        },
    },

    # ── 3. RAG threat intelligence ──────────────────────────────────────────────
    {
        "name": "query_threat_intelligence",
        "description": (
            "Query the vector database of known ransomware IOCs and historical DFIR "
            "cases. Use this to contextualise suspicious artefacts — e.g. confirm "
            "whether a process name or behaviour matches a known threat family. "
            "Results MUST NOT be treated as definitive; they support but do not "
            "replace forensic evidence from the actual artefacts."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Natural-language description to search, e.g. 'LockBit shadow copy deletion behaviour'.",
                },
                "top_k": {
                    "type": "integer",
                    "description": "Number of results (default: 5).",
                    "default": 5,
                },
            },
            "required": ["query"],
        },
    },

    # ── 4. Record a finding ─────────────────────────────────────────────────────
    {
        "name": "record_finding",
        "description": (
            "Persist a confirmed forensic finding to the investigation record. "
            "CRITICAL: the 'artifacts' array MUST contain at least one entry "
            "linking the finding to a specific, observed value "
            "(memory offset, PCAP frame number, file path, PID, etc.). "
            "Do NOT record speculative findings or findings derived solely from "
            "threat-intel matches — raw artefact evidence is required."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Short finding title."},
                "finding_type": {
                    "type": "string",
                    "enum": [
                        "ransomware_process",
                        "process_injection",
                        "suspicious_network",
                        "c2_communication",
                        "encrypted_tunnel",
                        "suspicious_file",
                        "registry_persistence",
                        "suspicious_driver",
                        "data_exfiltration",
                        "cryptographic_anomaly",
                        "defense_evasion",
                    ],
                },
                "severity": {
                    "type": "string",
                    "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                },
                "description": {
                    "type": "string",
                    "description": "Detailed analyst narrative for this finding.",
                },
                "artifacts": {
                    "type": "array",
                    "description": "REQUIRED artifact citations — minItems enforces evidence.",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {
                            "artifact_type": {
                                "type": "string",
                                "enum": [
                                    "memory_offset",
                                    "pcap_frame",
                                    "file_path",
                                    "registry_key",
                                    "process_pid",
                                    "ip_address",
                                    "domain",
                                    "hash",
                                ],
                            },
                            "value": {
                                "type": "string",
                                "description": "Exact observed value: offset, frame#, path, hash, etc.",
                            },
                            "context": {
                                "type": "string",
                                "description": "One sentence on why this artefact is significant.",
                            },
                        },
                        "required": ["artifact_type", "value"],
                    },
                },
                "mitre_attack": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "MITRE ATT&CK technique IDs, e.g. ['T1055', 'T1486'].",
                },
                "ioc_matches": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "IOC IDs from threat-intel that corroborate this finding.",
                },
            },
            "required": ["title", "finding_type", "severity", "description", "artifacts"],
        },
    },

    # ── 5. Finalise investigation ────────────────────────────────────────────────
    {
        "name": "finalize_investigation",
        "description": (
            "Synthesise all findings into the final narrative and optionally open "
            "a Jira ticket. Call this ONLY after completing all planned analysis. "
            "The executive_summary must be written for a CISO audience — no raw "
            "offsets, clear impact statement, recommended actions prioritised."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "executive_summary": {
                    "type": "string",
                    "description": "3–5 sentence management-level summary.",
                },
                "incident_classification": {
                    "type": "string",
                    "enum": [
                        "Ransomware Infection",
                        "Cryptominer",
                        "C2 Communication",
                        "Data Exfiltration",
                        "Lateral Movement",
                        "Suspicious Encryption Activity",
                        "No Malicious Activity Detected",
                        "Inconclusive",
                    ],
                },
                "confidence_level": {
                    "type": "string",
                    "enum": ["HIGH", "MEDIUM", "LOW"],
                    "description": "Confidence based on evidence quality and corroboration.",
                },
                "recommended_actions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Prioritised immediate response actions.",
                },
                "create_jira_ticket": {
                    "type": "boolean",
                    "description": "Whether to open a Jira incident ticket (default: true).",
                    "default": True,
                },
            },
            "required": [
                "executive_summary",
                "incident_classification",
                "confidence_level",
                "recommended_actions",
            ],
        },
    },
]
