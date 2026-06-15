"""
Volatility 3 Forensic Tool Wrapper

Supports the plugins most relevant to ransomware/crypto detection:
  windows.malfind      — injected code regions (ransomware DLL staging)
  windows.netscan      — active network connections (C2 beaconing)
  windows.pslist       — process list (identify anomalous parent-child)
  windows.pstree       — visual process tree
  windows.cmdline      — per-process command lines (vssadmin, cipher.exe abuse)
  windows.dlllist      — loaded DLLs (bcrypt.dll, libsodium loaded in odd processes)
  windows.handles      — open file handles (mass file open = encryption in progress)
  windows.filescan     — file system artifacts (.locked, .encrypted extensions)
  windows.registry.printkey — registry IOC hunting
  windows.hashdump     — credential theft indicator

Self-correction strategy:
  1. "No suitable address space" → wrong OS profile; re-run with detected profile
  2. Empty output → broaden scope (remove PID filter, widen offset range)
  3. FileNotFoundError → check image path and retry with corrected path
  4. Timeout → reduce scope (add PID filter) and retry
"""

from __future__ import annotations

import re
from typing import Optional

from tools.base import ForensicTool
from models.schemas import ToolResult, ToolStatus


# Known Volatility 3 error signatures mapped to correctable causes
_ERROR_PATTERNS = {
    r"No suitable address space": "profile_mismatch",
    r"Unable to validate the magic":  "corrupt_image_or_profile",
    r"FileNotFoundError":             "image_not_found",
    r"No layer named":                "layer_not_found",
    r"import error":                  "missing_plugin",
    r"NoneType.*has no attribute":    "plugin_parse_error",
}

# Crypto-relevant DLL names that raise suspicion when loaded in unexpected procs
CRYPTO_DLLS = frozenset({
    "bcrypt.dll", "bcryptprimitives.dll", "libsodium.dll",
    "cryptbase.dll", "cryptsp.dll", "ncrypt.dll",
    "libeay32.dll", "ssleay32.dll",
})

# File extensions that ransomware commonly adds
RANSOM_EXTENSIONS = frozenset({
    ".locked", ".encrypted", ".enc", ".crypt", ".cry", ".vault",
    ".wnry", ".wcry", ".wncry", ".locky", ".cerber", ".zepto",
    ".thor", ".aesir", ".odin", ".shit", ".lol", ".wallet",
})


class Volatility3Tool(ForensicTool):
    """
    Wrapper for Volatility 3 (vol.py).
    Constructs argv lists, parses tabular output into structured dicts,
    and maps stderr patterns to correctable error codes.
    """

    def __init__(self, vol_binary: str = "vol") -> None:
        self._binary = vol_binary   # typically "vol" or "python3 /path/to/vol.py"

    @property
    def name(self) -> str:
        return "volatility3"

    # ── Command builder ───────────────────────────────────────────────────────

    def build_command(self, params: dict) -> list[str]:
        """
        Build a Volatility 3 argv list from a high-level params dict.

        Required params:
          image_path (str)  — absolute path to memory image
          plugin (str)      — e.g. "windows.malfind"

        Optional:
          pid (int)         — filter to specific PID
          offset (str)      — hex offset for offset-based plugins
          key (str)         — registry key for printkey plugin
          extra_args (list) — passthrough args
        """
        image_path: str = params["image_path"]
        plugin: str = params["plugin"]

        cmd = [
            self._binary,
            "-f", image_path,
            "--renderer", "csv",   # CSV output is easier to parse than pretty-print
            plugin,
        ]

        if pid := params.get("pid"):
            cmd += ["--pid", str(pid)]

        if offset := params.get("offset"):
            cmd += ["--offset", str(offset)]

        if key := params.get("key"):
            cmd += ["--key", key]

        if extra_args := params.get("extra_args", []):
            cmd += extra_args

        return cmd

    # ── Output parser ─────────────────────────────────────────────────────────

    def parse_output(self, raw_stdout: str, params: dict) -> dict:
        """
        Parse CSV/tabular Volatility output into a structured dict.
        Returns normalised rows plus plugin-specific anomaly flags.
        """
        plugin: str = params.get("plugin", "")
        rows = self._parse_csv(raw_stdout)

        result: dict = {
            "plugin": plugin,
            "row_count": len(rows),
            "rows": rows,
            "anomalies": [],
        }

        if plugin == "windows.malfind":
            result["anomalies"] = self._analyse_malfind(rows)
        elif plugin == "windows.netscan":
            result["anomalies"] = self._analyse_netscan(rows)
        elif plugin == "windows.dlllist":
            result["anomalies"] = self._analyse_dlllist(rows)
        elif plugin == "windows.filescan":
            result["anomalies"] = self._analyse_filescan(rows)
        elif plugin == "windows.cmdline":
            result["anomalies"] = self._analyse_cmdline(rows)

        return result

    # ── Error classifier (drives self-correction) ─────────────────────────────

    def classify_error(self, result: ToolResult) -> str:
        """
        Map stderr/exit-code to a machine-readable failure code.
        The self-correction engine uses this code to decide what to fix.
        """
        stderr = result.stderr.lower()

        for pattern, code in _ERROR_PATTERNS.items():
            if re.search(pattern, result.stderr, re.IGNORECASE):
                return code

        if result.exit_code == -1:
            return "timeout"
        if result.exit_code == -2:
            return "binary_not_found"
        if not result.stdout.strip():
            return "empty_output"
        return "unknown_failure"

    # ── Plugin-specific anomaly detectors ────────────────────────────────────

    def _analyse_malfind(self, rows: list[dict]) -> list[dict]:
        """Flag MZ-header injections and PAGE_EXECUTE_READWRITE regions."""
        anomalies = []
        for row in rows:
            flags = []
            protection = row.get("Protection", "")
            hexdump = row.get("Hexdump", "") + row.get("Disasm", "")

            if "PAGE_EXECUTE_READWRITE" in protection:
                flags.append("rwx_region")
            if re.search(r"4d\s*5a|MZ", hexdump, re.IGNORECASE):
                flags.append("mz_header_in_memory")
            if flags:
                anomalies.append({
                    "pid": row.get("PID"),
                    "process": row.get("Process"),
                    "virtual_address": row.get("Start VPN"),
                    "protection": protection,
                    "flags": flags,
                    "artifact_key": f"malfind@VA:{row.get('Start VPN')}:PID:{row.get('PID')}",
                })
        return anomalies

    def _analyse_netscan(self, rows: list[dict]) -> list[dict]:
        """Detect non-standard port usage and suspicious foreign addresses."""
        anomalies = []
        common_ports = {80, 443, 53, 22, 25, 587, 993, 995, 3389, 8080, 8443}
        for row in rows:
            foreign_port = self._int(row.get("ForeignPort", "0"))
            state = row.get("State", "")
            proc = row.get("Owner", "")
            foreign_addr = row.get("ForeignAddr", "")

            flags = []
            if state == "ESTABLISHED" and foreign_port not in common_ports and foreign_port > 0:
                flags.append("non_standard_port")
            if any(p in proc.lower() for p in ["svchost", "explorer", "notepad"]) and state == "ESTABLISHED":
                flags.append("unusual_process_connection")
            if flags:
                anomalies.append({
                    "pid": row.get("PID"),
                    "process": proc,
                    "local": f"{row.get('LocalAddr')}:{row.get('LocalPort')}",
                    "foreign": f"{foreign_addr}:{foreign_port}",
                    "state": state,
                    "flags": flags,
                    "artifact_key": f"netscan@{foreign_addr}:{foreign_port}:PID:{row.get('PID')}",
                })
        return anomalies

    def _analyse_dlllist(self, rows: list[dict]) -> list[dict]:
        """Flag cryptographic DLLs loaded into unexpected processes."""
        anomalies = []
        for row in rows:
            dll_name = (row.get("Name") or row.get("Base") or "").lower().split("\\")[-1]
            if dll_name in CRYPTO_DLLS:
                proc = row.get("Process") or row.get("PID", "")
                anomalies.append({
                    "pid": row.get("PID"),
                    "process": proc,
                    "dll": dll_name,
                    "base_address": row.get("Base"),
                    "flags": ["crypto_dll_loaded"],
                    "artifact_key": f"dlllist@{dll_name}:PID:{row.get('PID')}",
                })
        return anomalies

    def _analyse_filescan(self, rows: list[dict]) -> list[dict]:
        """Detect files with ransomware-associated extensions."""
        anomalies = []
        for row in rows:
            name = (row.get("Name") or "").lower()
            for ext in RANSOM_EXTENSIONS:
                if name.endswith(ext):
                    anomalies.append({
                        "file": row.get("Name"),
                        "offset": row.get("Offset"),
                        "flags": [f"ransom_extension:{ext}"],
                        "artifact_key": f"filescan@offset:{row.get('Offset')}:{name}",
                    })
                    break
        return anomalies

    def _analyse_cmdline(self, rows: list[dict]) -> list[dict]:
        """Detect ransomware-typical command-line patterns."""
        suspicious_cmds = [
            (r"vssadmin\s+delete\s+shadows",     "shadow_copy_deletion"),
            (r"wmic\s+shadowcopy\s+delete",       "shadow_copy_deletion_wmic"),
            (r"bcdedit.*recoveryenabled\s+no",    "recovery_disabled"),
            (r"cipher\s+/w",                      "disk_wipe"),
            (r"net\s+stop\s+\w+backup",           "backup_service_stopped"),
            (r"wevtutil\s+cl",                    "event_log_cleared"),
        ]
        anomalies = []
        for row in rows:
            cmdline = row.get("Args") or row.get("Cmdline") or ""
            for pattern, flag in suspicious_cmds:
                if re.search(pattern, cmdline, re.IGNORECASE):
                    anomalies.append({
                        "pid": row.get("PID"),
                        "process": row.get("Process"),
                        "cmdline": cmdline[:500],
                        "flags": [flag],
                        "artifact_key": f"cmdline@PID:{row.get('PID')}:{flag}",
                    })
                    break
        return anomalies

    # ── CSV parser ────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_csv(raw: str) -> list[dict]:
        """Parse Volatility's --renderer csv output into row dicts."""
        import csv, io
        rows = []
        reader = csv.DictReader(io.StringIO(raw))
        for row in reader:
            rows.append(dict(row))
        return rows

    @staticmethod
    def _int(val: str, default: int = 0) -> int:
        try:
            return int(val)
        except (ValueError, TypeError):
            return default
