"""
Forensic tool wrappers for Volatility 3 and TShark.

Security contract: every subprocess call uses a list-based argument array —
shell=True is NEVER used — preventing command injection from LLM-generated input.
Allowed plugin names are enforced against a whitelist before any exec.
"""
import re
import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from ..config import PYTHON_PATH, TSHARK_PATH, TOOL_TIMEOUT_SECONDS, VOLATILITY3_PATH


# ── Shared result type ─────────────────────────────────────────────────────────

@dataclass
class ToolResult:
    """Immutable, serialisable result from one forensic tool execution."""

    success: bool
    stdout: str
    stderr: str
    exit_code: int
    duration_ms: int
    command: List[str]

    @property
    def is_empty_result(self) -> bool:
        """True when the tool ran cleanly but produced no rows (header-only)."""
        if not self.success:
            return False
        stripped = self.stdout.strip()
        return not stripped or stripped.count("\n") < 1

    def to_llm_string(self) -> str:
        """Compact summary fed back to the LLM as tool result content."""
        parts = [
            f"EXIT_CODE: {self.exit_code}",
            f"DURATION_MS: {self.duration_ms}",
            f"COMMAND: {' '.join(shlex.quote(a) for a in self.command)}",
        ]
        if self.stdout:
            parts.append(f"STDOUT:\n{self.stdout[:8000]}")
        if self.stderr:
            parts.append(f"STDERR:\n{self.stderr[:2000]}")
        return "\n".join(parts)


# ── Subprocess runner ──────────────────────────────────────────────────────────

def _run(args: List[str], timeout: int = TOOL_TIMEOUT_SECONDS) -> ToolResult:
    """Execute args list without shell interpretation."""
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        ms = int((time.monotonic() - t0) * 1000)
        return ToolResult(
            success=(proc.returncode == 0),
            stdout=proc.stdout,
            stderr=proc.stderr,
            exit_code=proc.returncode,
            duration_ms=ms,
            command=args,
        )
    except subprocess.TimeoutExpired:
        ms = int((time.monotonic() - t0) * 1000)
        return ToolResult(
            success=False, stdout="", stderr=f"TIMEOUT after {timeout}s",
            exit_code=-1, duration_ms=ms, command=args,
        )
    except FileNotFoundError as exc:
        return ToolResult(
            success=False, stdout="", stderr=f"Executable not found: {exc}",
            exit_code=-2, duration_ms=0, command=args,
        )


# ── Volatility 3 ──────────────────────────────────────────────────────────────

# Explicit allowlist — LLM cannot invoke arbitrary system commands via plugin name
ALLOWED_VOL_PLUGINS = frozenset({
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
})

# Maps substrings found in stderr/stdout to a machine-readable error class
# that the self-correction prompt can act on.
_VOL_ERROR_PATTERNS: Dict[str, str] = {
    "unable to determine os": "profile_mismatch",
    "no suitable address space": "profile_mismatch",
    "unsatisfied requirement": "missing_symbol_table",
    "could not find a symbol": "missing_symbol_table",
    "no such file or directory": "file_not_found",
    "permission denied": "permission_error",
    "timeout": "timeout",
}

# Characters allowed in extra plugin arguments
_SAFE_ARG_RE = re.compile(r"^[\w\-\.=:/]+$")


def run_volatility(
    memory_path: str,
    plugin: str,
    extra_args: Optional[List[str]] = None,
    pid: Optional[int] = None,
) -> ToolResult:
    """
    Execute a Volatility 3 plugin against a memory image.

    Args:
        memory_path: Absolute path to the memory dump.
        plugin:      Fully-qualified plugin (must be in ALLOWED_VOL_PLUGINS).
        extra_args:  Additional plugin-specific flags, validated against _SAFE_ARG_RE.
        pid:         If set, appends --pid <pid> (integer cast prevents injection).

    Raises:
        ValueError: plugin not whitelisted or extra_arg contains unsafe chars.
    """
    if plugin not in ALLOWED_VOL_PLUGINS:
        raise ValueError(
            f"Plugin '{plugin}' not in allowlist.  "
            f"Permitted: {sorted(ALLOWED_VOL_PLUGINS)}"
        )

    if not Path(memory_path).is_file():
        return ToolResult(
            success=False, stdout="",
            stderr=f"Memory file not found: {memory_path}",
            exit_code=-3, duration_ms=0, command=[],
        )

    args = [PYTHON_PATH, VOLATILITY3_PATH, "-f", memory_path]

    if pid is not None:
        args += ["--pid", str(int(pid))]  # cast to int — no injection possible

    args.append(plugin)

    if extra_args:
        for arg in extra_args:
            if not _SAFE_ARG_RE.match(arg):
                raise ValueError(f"Unsafe extra_arg rejected: {arg!r}")
        args.extend(extra_args)

    return _run(args)


def classify_volatility_error(result: ToolResult) -> Optional[str]:
    """Return a human-readable error class to drive self-correction prompts."""
    combined = (result.stderr + result.stdout).lower()
    for pattern, cls in _VOL_ERROR_PATTERNS.items():
        if pattern in combined:
            return cls
    return None


# ── TShark ────────────────────────────────────────────────────────────────────

# Display filters are validated against this pattern before use
_SAFE_FILTER_RE = re.compile(r'^[\w\.\-\=\!\<\>\|\&\(\)\s\"\'\:\,\/\[\]]+$')
_SAFE_FIELD_RE = re.compile(r'^[\w\.\-_]+$')
_SAFE_STAT_RE = re.compile(r'^[\w\.,\-/]+$')


def run_tshark(
    pcap_path: str,
    display_filter: Optional[str] = None,
    fields: Optional[List[str]] = None,
    output_format: str = "text",
    statistics: Optional[str] = None,
) -> ToolResult:
    """
    Run TShark analysis on a PCAP/PCAPNG file.

    Args:
        pcap_path:      Absolute path to the capture file.
        display_filter: Wireshark display filter (validated).
        fields:         Field names for -T fields extraction.
        output_format:  "text" | "json" | "fields".
        statistics:     -z statistics string (e.g. "conv,tcp").

    Raises:
        ValueError: if filter, field, or statistics contain unsafe characters.
    """
    if not Path(pcap_path).is_file():
        return ToolResult(
            success=False, stdout="",
            stderr=f"PCAP not found: {pcap_path}",
            exit_code=-3, duration_ms=0, command=[],
        )

    args = [TSHARK_PATH, "-r", pcap_path]

    if display_filter:
        if not _SAFE_FILTER_RE.match(display_filter):
            raise ValueError(f"Unsafe display filter: {display_filter!r}")
        args += ["-Y", display_filter]

    if statistics:
        if not _SAFE_STAT_RE.match(statistics):
            raise ValueError(f"Unsafe statistics string: {statistics!r}")
        args += ["-z", statistics, "-q"]

    if output_format == "json":
        args += ["-T", "json"]
    elif output_format == "fields" and fields:
        args += ["-T", "fields"]
        for f in fields:
            if not _SAFE_FIELD_RE.match(f):
                raise ValueError(f"Unsafe field name: {f!r}")
            args += ["-e", f]
        args += ["-E", "header=y", "-E", "separator=,"]

    return _run(args)
