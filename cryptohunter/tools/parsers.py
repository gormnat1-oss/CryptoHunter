"""
Output parsers for Volatility 3 and TShark.

Each parser returns a list of dicts where every record contains
a traceable artifact citation (memory offset, PCAP frame number, etc.)
that the agent can embed directly in findings without rephrasing.
"""
import re
from typing import Dict, List, Optional


# ── Volatility parsers ────────────────────────────────────────────────────────

def parse_malfind(stdout: str) -> List[Dict]:
    """
    Parse windows.malfind.Malfind.

    Key artifact citation per record: virtual_address (memory offset of the
    suspicious VAD node).
    """
    findings: List[Dict] = []
    lines = stdout.strip().splitlines()
    for line in lines[1:]:
        line = line.strip()
        if not line or line.startswith(("Volatility", "Progress", "*")):
            continue
        parts = re.split(r"\s+", line, maxsplit=9)
        if len(parts) < 6:
            continue
        try:
            findings.append({
                "pid": int(parts[0]),
                "process_name": parts[1],
                "virtual_address": parts[2],    # ← ARTIFACT CITATION (memory offset)
                "end_vpn": parts[3],
                "vad_tag": parts[4],
                "protection": parts[5],
                "artifact_type": "injected_memory_region",
                "source_plugin": "windows.malfind.Malfind",
            })
        except (ValueError, IndexError):
            continue
    return findings


def parse_netscan(stdout: str) -> List[Dict]:
    """
    Parse windows.netscan.NetScan / windows.netstat.NetStat.

    Key artifact citation: memory_offset (pool header address of the
    _TCP_ENDPOINT or _UDP_ENDPOINT structure).
    """
    findings: List[Dict] = []
    lines = stdout.strip().splitlines()
    for line in lines[1:]:
        line = line.strip()
        if not line or line.startswith(("Volatility", "Progress")):
            continue
        parts = re.split(r"\s+", line, maxsplit=8)
        if len(parts) < 5:
            continue
        try:
            findings.append({
                "memory_offset": parts[0],      # ← ARTIFACT CITATION
                "protocol": parts[1],
                "local_address": parts[2],
                "foreign_address": parts[3],
                "state": parts[4] if len(parts) > 4 else "N/A",
                "pid": int(parts[5]) if len(parts) > 5 and parts[5].isdigit() else None,
                "owner_process": parts[6] if len(parts) > 6 else "N/A",
                "artifact_type": "network_connection",
                "source_plugin": "windows.netscan.NetScan",
            })
        except (ValueError, IndexError):
            continue
    return findings


def parse_pslist(stdout: str) -> List[Dict]:
    """
    Parse windows.pslist.PsList / windows.psscan.PsScan.

    Key artifact citation: offset (EPROCESS pool address).
    """
    findings: List[Dict] = []
    lines = stdout.strip().splitlines()
    for line in lines[1:]:
        line = line.strip()
        if not line or line.startswith(("Volatility", "Progress")):
            continue
        parts = re.split(r"\s+", line, maxsplit=7)
        if len(parts) < 4:
            continue
        try:
            findings.append({
                "pid": int(parts[0]) if parts[0].isdigit() else None,
                "ppid": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
                "process_name": parts[2],
                "offset": parts[3],             # ← ARTIFACT CITATION (EPROCESS addr)
                "threads": parts[4] if len(parts) > 4 else "N/A",
                "handles": parts[5] if len(parts) > 5 else "N/A",
                "artifact_type": "process",
                "source_plugin": "windows.pslist.PsList",
            })
        except (ValueError, IndexError):
            continue
    return findings


def parse_cmdline(stdout: str) -> List[Dict]:
    """
    Parse windows.cmdline.CmdLine output.

    Key artifact citations: pid and the full command-line string.
    """
    findings: List[Dict] = []
    current: Optional[Dict] = None
    for line in stdout.splitlines():
        # Header pattern: "PID   Process    Args"
        if re.match(r"^\d+\s+\w", line):
            parts = line.split(None, 2)
            if current:
                findings.append(current)
            current = {
                "pid": int(parts[0]),
                "process_name": parts[1] if len(parts) > 1 else "",
                "cmdline": parts[2].strip() if len(parts) > 2 else "",
                "artifact_type": "process_cmdline",
                "source_plugin": "windows.cmdline.CmdLine",
            }
        elif current and line.strip():
            current["cmdline"] += " " + line.strip()
    if current:
        findings.append(current)
    return findings


# ── TShark parsers ─────────────────────────────────────────────────────────────

def parse_tshark_fields(stdout: str, field_names: List[str]) -> List[Dict]:
    """
    Parse TShark -T fields CSV output.

    Key artifact citation: frame.number (always requested as the first field).
    """
    findings: List[Dict] = []
    lines = stdout.strip().splitlines()
    if not lines:
        return findings

    headers = [h.strip() for h in lines[0].split(",")]

    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split(",")
        record: Dict = {}
        for i, header in enumerate(headers):
            record[header] = parts[i].strip() if i < len(parts) else ""

        if "frame.number" in record:
            record["artifact_type"] = "pcap_frame"   # ← ARTIFACT CITATION
        findings.append(record)

    return findings


def flag_suspicious_connections(
    connections: List[Dict],
    known_bad_ips: Optional[List[str]] = None,
) -> List[Dict]:
    """
    Heuristic triage of netscan results.
    Returns only entries that match at least one suspicion indicator.
    """
    SUSPICIOUS_PORTS = {4444, 8443, 8080, 9090, 31337, 1337, 6666, 6667, 4545}
    bad_ips = set(known_bad_ips or [])
    flagged: List[Dict] = []

    for conn in connections:
        reasons: List[str] = []
        foreign = conn.get("foreign_address", "")
        host = foreign.rsplit(":", 1)[0] if ":" in foreign else foreign

        try:
            port = int(foreign.rsplit(":", 1)[1])
            if port in SUSPICIOUS_PORTS:
                reasons.append(f"suspicious_port:{port}")
        except (ValueError, IndexError):
            pass

        if host in bad_ips:
            reasons.append(f"known_bad_ip:{host}")

        if reasons:
            flagged.append({**conn, "suspicion_reasons": reasons})

    return flagged
