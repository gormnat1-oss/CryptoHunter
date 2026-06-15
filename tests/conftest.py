"""
Shared fixtures and environment setup for the CryptoHunter test suite.

IMPORTANT: os.environ must be patched BEFORE any cryptohunter import, because
config.py calls os.environ["ANTHROPIC_API_KEY"] at module-load time.
This file is loaded by pytest before any test module, so the setdefault call
here runs first.
"""
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

# Patch required env var before cryptohunter is imported anywhere
os.environ.setdefault("ANTHROPIC_API_KEY", "sk-ant-test-key-for-unit-tests")


# ── Shared sample Volatility output strings ────────────────────────────────────

PSLIST_OUTPUT = """\
PID\tPPID\tImageFileName\tOffset(V)\tThreads\tHandles\tSessionId
4\t0\tSystem\t0xfa8000c69040\t95\t411\t-
440\t4\tsmss.exe\t0xfa8001a7b060\t2\t29\t-
532\t524\tsvchost.exe\t0xfa8001b4b060\t12\t340\t0
1234\t532\tnotepad.exe\t0xfa8003c1f060\t3\t78\t1
"""

MALFIND_OUTPUT = """\
PID\tProcess\tStart VPN\tEnd VPN\tTag\tProtection\tCommitCharge\tPrivateMemory\tFile output\tHexDump
1234\tnotepad.exe\t0x400000\t0x40ffff\tVad \tPAGE_EXECUTE_READWRITE\t12\t1\tDisabled
5678\texplorer.exe\t0x1000000\t0x100ffff\tVadS\tPAGE_EXECUTE_READWRITE\t8\t1\tDisabled
"""

NETSCAN_OUTPUT = """\
Offset\tProto\tLocalAddr\tForeignAddr\tState\tPID\tOwner\tCreated
0xfa8003d29010\tTCPv4\t192.168.1.5:49823\t185.220.101.45:4444\tESTABLISHED\t1234\tnotepad.exe\t2023-01-01 12:00:00
0xfa8003d30020\tTCPv4\t192.168.1.5:49824\t8.8.8.8:443\tESTABLISHED\t532\tsvchost.exe\t2023-01-01 12:01:00
0xfa8003d31030\tUDPv4\t0.0.0.0:5355\t*:*\t\t532\tsvchost.exe\t2023-01-01 12:02:00
"""

CMDLINE_OUTPUT = """\
1234\tnotepad.exe\tC:\\Windows\\System32\\notepad.exe
532\tsvchost.exe\tC:\\Windows\\System32\\svchost.exe -k netsvcs
5678\tvssadmin.exe\tvssadmin delete shadows /all /quiet
"""

TSHARK_FIELDS_OUTPUT = """\
frame.number,ip.src,ip.dst,tcp.dstport,frame.len
1,192.168.1.5,185.220.101.45,4444,120
2,185.220.101.45,192.168.1.5,49823,64
3,192.168.1.5,185.220.101.45,4444,1480
"""


# ── Fixtures ───────────────────────────────────────────────────────────────────

@pytest.fixture
def tmp_memory_file(tmp_path):
    """A real (empty) file that passes Path.is_file() checks."""
    p = tmp_path / "test.raw"
    p.write_bytes(b"\x00" * 64)
    return str(p)


@pytest.fixture
def tmp_pcap_file(tmp_path):
    p = tmp_path / "test.pcap"
    p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)  # pcap magic header
    return str(p)


@pytest.fixture
def sample_findings():
    return [
        {
            "finding_id": "aabb1122",
            "title": "RWX Memory Injection in notepad.exe",
            "finding_type": "injected_code",
            "severity": "CRITICAL",
            "description": "PAGE_EXECUTE_READWRITE region with no file backing.",
            "artifacts": [
                {"type": "memory_offset", "value": "0x400000", "process": "notepad.exe"},
            ],
            "mitre_attack": ["T1055", "T1055.001"],
            "ioc_matches": ["R003"],
        },
        {
            "finding_id": "ccdd3344",
            "title": "Shadow Copy Deletion",
            "finding_type": "defense_evasion",
            "severity": "HIGH",
            "description": "vssadmin delete shadows observed in cmdline.",
            "artifacts": [
                {"type": "process_cmdline", "value": "vssadmin delete shadows /all /quiet", "pid": 5678},
            ],
            "mitre_attack": ["T1490"],
            "ioc_matches": ["R001"],
        },
    ]
