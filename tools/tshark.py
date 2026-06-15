"""
TShark Network Capture Analysis Wrapper

Detection targets:
  - High-entropy TLS traffic on non-standard ports (encrypted C2 tunnels)
  - DNS-over-HTTPS (DoH) beaconing patterns
  - Large outbound data transfers (pre-encryption exfiltration)
  - Cryptocurrency mining (Stratum protocol / mining pool IPs)
  - Tor traffic (SOCKS5 to 9050/9150)
  - Anomalous connection frequency (rapid reconnect = C2 heartbeat)
  - JA3/JA3S fingerprinting (known malicious TLS clients)

Self-correction strategy:
  1. Syntax error in display filter → strip unknown field names and retry
  2. Empty results → widen time window or remove IP filter
  3. File not found → check extension (.pcap vs .pcapng) and retry
  4. Timeout → add packet count limit (-c N) and retry
"""

from __future__ import annotations

import json
import re
from typing import Optional

from tools.base import ForensicTool
from models.schemas import ToolResult, ToolStatus


_ERROR_PATTERNS = {
    r"tshark: .*syntax error":          "filter_syntax_error",
    r"tshark: Invalid filter":          "invalid_display_filter",
    r"No such file":                    "pcap_not_found",
    r"tshark: The file .* doesn't exist": "pcap_not_found",
    r"permission denied":               "permission_denied",
}

# Known mining pool ports
MINING_PORTS = {3333, 4444, 5555, 7777, 8333, 14444, 45700}

# JA3 hashes associated with common malware families (illustrative subset)
MALICIOUS_JA3 = {
    "e7d705a3286e19ea42f587b6b0dd5940",   # Cobalt Strike
    "6bea65232d3362f2f24b1e1e25e2e0e0",   # Emotet
    "51c64c77e60f3980eea90869b68c58a8",   # Metasploit Meterpreter
}


class TSharkTool(ForensicTool):
    """
    Wrapper for TShark (Wireshark CLI).
    Supports display-filter–based queries and JSON output for structured parsing.
    """

    def __init__(self, tshark_binary: str = "tshark") -> None:
        self._binary = tshark_binary

    @property
    def name(self) -> str:
        return "tshark"

    # ── Command builder ───────────────────────────────────────────────────────

    def build_command(self, params: dict) -> list[str]:
        """
        Build a TShark argv list.

        Required params:
          pcap_path (str)       — absolute path to .pcap/.pcapng file
          analysis_type (str)   — determines which fields/filters to use:
                                  "tls_anomaly" | "dns_beacon" | "data_exfil" |
                                  "mining" | "ja3" | "high_freq" | "raw_filter"

        Optional:
          display_filter (str)  — custom Wireshark display filter
          packet_limit (int)    — -c N to cap output
          time_range (str)      — "start_ts,end_ts" for --time-stamp-type filtering
        """
        pcap: str = params["pcap_path"]
        analysis_type: str = params.get("analysis_type", "raw_filter")

        cmd = [
            self._binary,
            "-r", pcap,
            "-T", "json",           # JSON output for structured parsing
            "-x",                   # include hex dump (entropy analysis)
        ]

        # Apply packet limit if provided (self-correction for timeouts)
        if limit := params.get("packet_limit"):
            cmd += ["-c", str(limit)]

        # Build the display filter based on analysis type
        display_filter = self._build_filter(params, analysis_type)
        if display_filter:
            cmd += ["-Y", display_filter]

        # Field selection to keep output compact
        fields = self._select_fields(analysis_type)
        if fields:
            cmd[cmd.index("-T") + 1] = "fields"  # switch to -T fields for compactness
            if "json" in cmd:
                cmd.remove("json")
            if "-x" in cmd:
                cmd.remove("-x")
            cmd += ["-E", "header=y", "-E", "separator=,"]
            for field in fields:
                cmd += ["-e", field]

        return cmd

    # ── Output parser ─────────────────────────────────────────────────────────

    def parse_output(self, raw_stdout: str, params: dict) -> dict:
        """Parse TShark field output into structured anomaly dicts."""
        analysis_type = params.get("analysis_type", "raw_filter")
        rows = self._parse_fields_csv(raw_stdout)

        result: dict = {
            "analysis_type": analysis_type,
            "pcap_path": params.get("pcap_path"),
            "packet_count": len(rows),
            "rows": rows[:200],    # cap rows sent to LLM
            "anomalies": [],
        }

        if analysis_type == "tls_anomaly":
            result["anomalies"] = self._analyse_tls(rows)
        elif analysis_type == "dns_beacon":
            result["anomalies"] = self._analyse_dns(rows)
        elif analysis_type == "data_exfil":
            result["anomalies"] = self._analyse_exfil(rows)
        elif analysis_type == "mining":
            result["anomalies"] = self._analyse_mining(rows)
        elif analysis_type == "ja3":
            result["anomalies"] = self._analyse_ja3(rows)
        elif analysis_type == "high_freq":
            result["anomalies"] = self._analyse_high_freq(rows)

        return result

    # ── Error classifier ──────────────────────────────────────────────────────

    def classify_error(self, result: ToolResult) -> str:
        for pattern, code in _ERROR_PATTERNS.items():
            if re.search(pattern, result.stderr, re.IGNORECASE):
                return code
        if result.exit_code == -1:
            return "timeout"
        if not result.stdout.strip():
            return "empty_output"
        return "unknown_failure"

    # ── Display filter builders ───────────────────────────────────────────────

    def _build_filter(self, params: dict, analysis_type: str) -> str:
        custom = params.get("display_filter", "")
        if custom:
            return custom

        filters = {
            "tls_anomaly": (
                "tls && !(tcp.dstport == 443) && !(tcp.dstport == 8443)"
            ),
            "dns_beacon": (
                "dns && dns.qry.type == 1"           # A-record queries only
            ),
            "data_exfil": (
                "tcp && tcp.len > 0 && ip.dst != 10.0.0.0/8 "
                "&& ip.dst != 192.168.0.0/16 && ip.dst != 172.16.0.0/12"
            ),
            "mining": " || ".join(
                f"tcp.dstport == {p}" for p in MINING_PORTS
            ),
            "ja3": "tls.handshake.type == 1",        # ClientHello only
            "high_freq": "tcp.flags.syn == 1 && tcp.flags.ack == 0",
        }
        return filters.get(analysis_type, "")

    def _select_fields(self, analysis_type: str) -> list[str]:
        base = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst"]
        type_fields: dict[str, list[str]] = {
            "tls_anomaly":  base + ["tcp.dstport", "tls.record.version", "tls.record.content_type", "frame.len"],
            "dns_beacon":   base + ["dns.qry.name", "dns.resp.name", "dns.flags.response"],
            "data_exfil":   base + ["tcp.dstport", "tcp.len", "frame.len"],
            "mining":       base + ["tcp.dstport", "tcp.payload"],
            "ja3":          base + ["tcp.dstport", "tls.handshake.ja3", "tls.handshake.extensions_server_name"],
            "high_freq":    base + ["tcp.dstport"],
        }
        return type_fields.get(analysis_type, base)

    # ── Anomaly analysers ─────────────────────────────────────────────────────

    def _analyse_tls(self, rows: list[dict]) -> list[dict]:
        anomalies = []
        for row in rows:
            port = int(row.get("tcp.dstport") or 0)
            flags = []
            if port not in {443, 8443, 993, 995, 465} and port > 0:
                flags.append(f"tls_on_non_standard_port:{port}")
            if flags:
                anomalies.append({
                    "frame": row.get("frame.number"),
                    "src": row.get("ip.src"),
                    "dst": f"{row.get('ip.dst')}:{port}",
                    "flags": flags,
                    "artifact_key": f"tshark@frame:{row.get('frame.number')}:tls_anomaly",
                })
        return anomalies

    def _analyse_dns(self, rows: list[dict]) -> list[dict]:
        """Flag high-frequency DNS queries to a single domain (beacon pattern)."""
        from collections import Counter
        domain_counts: Counter = Counter()
        frame_by_domain: dict[str, str] = {}
        for row in rows:
            domain = row.get("dns.qry.name", "")
            if domain:
                domain_counts[domain] += 1
                if domain not in frame_by_domain:
                    frame_by_domain[domain] = row.get("frame.number", "?")

        anomalies = []
        for domain, count in domain_counts.items():
            if count >= 30:  # 30+ queries = beacon threshold
                anomalies.append({
                    "domain": domain,
                    "query_count": count,
                    "first_frame": frame_by_domain[domain],
                    "flags": ["high_frequency_dns_beacon"],
                    "artifact_key": f"tshark@dns_beacon:{domain}:count:{count}:first_frame:{frame_by_domain[domain]}",
                })
        return anomalies

    def _analyse_exfil(self, rows: list[dict]) -> list[dict]:
        """Flag large outbound transfers to public IPs."""
        from collections import defaultdict
        bytes_by_dest: dict[str, int] = defaultdict(int)
        first_frame: dict[str, str] = {}
        for row in rows:
            dst = f"{row.get('ip.dst')}:{row.get('tcp.dstport', '0')}"
            n = int(row.get("tcp.len") or 0)
            bytes_by_dest[dst] += n
            if dst not in first_frame:
                first_frame[dst] = row.get("frame.number", "?")

        anomalies = []
        for dest, total in bytes_by_dest.items():
            if total >= 1_000_000:  # 1 MB threshold
                anomalies.append({
                    "destination": dest,
                    "bytes_transferred": total,
                    "first_frame": first_frame[dest],
                    "flags": ["large_outbound_transfer"],
                    "artifact_key": f"tshark@exfil:{dest}:bytes:{total}:first_frame:{first_frame[dest]}",
                })
        return anomalies

    def _analyse_mining(self, rows: list[dict]) -> list[dict]:
        anomalies = []
        for row in rows:
            payload = row.get("tcp.payload", "")
            flags = []
            if re.search(r"stratum\+tcp|mining\.subscribe|mining\.authorize", payload, re.IGNORECASE):
                flags.append("stratum_mining_protocol")
            port = int(row.get("tcp.dstport") or 0)
            if port in MINING_PORTS:
                flags.append(f"known_mining_port:{port}")
            if flags:
                anomalies.append({
                    "frame": row.get("frame.number"),
                    "src": row.get("ip.src"),
                    "dst": f"{row.get('ip.dst')}:{port}",
                    "flags": flags,
                    "artifact_key": f"tshark@frame:{row.get('frame.number')}:crypto_mining",
                })
        return anomalies

    def _analyse_ja3(self, rows: list[dict]) -> list[dict]:
        anomalies = []
        for row in rows:
            ja3 = (row.get("tls.handshake.ja3") or "").lower()
            if ja3 in MALICIOUS_JA3:
                anomalies.append({
                    "frame": row.get("frame.number"),
                    "src": row.get("ip.src"),
                    "dst": row.get("ip.dst"),
                    "ja3_hash": ja3,
                    "sni": row.get("tls.handshake.extensions_server_name"),
                    "flags": ["known_malicious_ja3"],
                    "artifact_key": f"tshark@frame:{row.get('frame.number')}:ja3:{ja3}",
                })
        return anomalies

    def _analyse_high_freq(self, rows: list[dict]) -> list[dict]:
        """Detect rapid SYN flood patterns (C2 reconnect loop)."""
        from collections import Counter
        src_counts: Counter = Counter(r.get("ip.src", "") for r in rows)
        return [
            {
                "source_ip": ip,
                "syn_count": count,
                "flags": ["high_frequency_syn"],
                "artifact_key": f"tshark@syn_flood:{ip}:count:{count}",
            }
            for ip, count in src_counts.items()
            if count >= 50
        ]

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_fields_csv(raw: str) -> list[dict]:
        import csv, io
        rows = []
        reader = csv.DictReader(io.StringIO(raw))
        for row in reader:
            rows.append(dict(row))
        return rows
