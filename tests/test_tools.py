"""
Unit tests for forensic tool wrappers.
Run: pytest tests/ -v

These tests use mock subprocess results so no actual Volatility/TShark
binary is needed — safe to run on any machine including CI.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from models.schemas import ToolStatus
from tools.volatility import Volatility3Tool
from tools.tshark import TSharkTool


# ── Volatility3Tool tests ─────────────────────────────────────────────────────

class TestVolatility3Tool:

    def setup_method(self):
        self.tool = Volatility3Tool(vol_binary="vol")

    def test_build_command_basic(self):
        cmd = self.tool.build_command({
            "image_path": "/cases/mem.raw",
            "plugin": "windows.malfind",
        })
        assert "/cases/mem.raw" in cmd
        assert "windows.malfind" in cmd
        assert "--renderer" in cmd
        assert "csv" in cmd

    def test_build_command_with_pid(self):
        cmd = self.tool.build_command({
            "image_path": "/cases/mem.raw",
            "plugin": "windows.dlllist",
            "pid": 1234,
        })
        assert "--pid" in cmd
        assert "1234" in cmd

    def test_no_shell_injection(self):
        # argv list must never contain shell metacharacters as a single string
        cmd = self.tool.build_command({
            "image_path": "/cases/mem.raw",
            "plugin": "windows.malfind",
        })
        assert isinstance(cmd, list)
        # Each element is a distinct argument — no shell expansion possible
        for arg in cmd:
            assert isinstance(arg, str)

    def test_parse_malfind_detects_mz(self):
        sample_csv = (
            "PID,Process,Start VPN,End VPN,Tag,Protection,CommitCharge,PrivateMemory,File output,Hexdump,Disasm\n"
            "1234,svchost.exe,0xffff8000,0xffff9000,VadS,PAGE_EXECUTE_READWRITE,1,1,-,"
            "4d 5a 90 00 03 00 00 00,push ebp\n"
        )
        result = self.tool.parse_output(sample_csv, {"plugin": "windows.malfind"})
        assert result["row_count"] == 1
        anomalies = result["anomalies"]
        assert len(anomalies) == 1
        flags = anomalies[0]["flags"]
        assert "mz_header_in_memory" in flags
        assert "rwx_region" in flags
        # artifact_key must be present — no finding without evidence ref
        assert "artifact_key" in anomalies[0]
        assert "VA:" in anomalies[0]["artifact_key"]

    def test_parse_filescan_ransom_extension(self):
        csv = (
            "Offset,Name,Size\n"
            "0xffff1234,\\Users\\victim\\document.wncry,4096\n"
            "0xffff5678,\\Users\\victim\\normal.txt,1024\n"
        )
        result = self.tool.parse_output(csv, {"plugin": "windows.filescan"})
        anomalies = result["anomalies"]
        assert len(anomalies) == 1
        assert "ransom_extension:.wncry" in anomalies[0]["flags"]

    def test_classify_error_profile_mismatch(self):
        result = MagicMock()
        result.stderr = "No suitable address space was found for the provided DTB"
        result.exit_code = 1
        result.stdout = ""
        assert self.tool.classify_error(result) == "profile_mismatch"

    def test_classify_error_empty_output(self):
        result = MagicMock()
        result.stderr = ""
        result.exit_code = 0
        result.stdout = "  \n  "
        assert self.tool.classify_error(result) == "empty_output"

    def test_classify_error_timeout(self):
        result = MagicMock()
        result.exit_code = -1
        result.stderr = "TIMEOUT after 300s"
        result.stdout = ""
        assert self.tool.classify_error(result) == "timeout"

    def test_cmdline_shadow_copy_detection(self):
        csv = (
            "PID,Process,Args\n"
            "9999,cmd.exe,vssadmin delete shadows /all /quiet\n"
        )
        result = self.tool.parse_output(csv, {"plugin": "windows.cmdline"})
        anomalies = result["anomalies"]
        assert len(anomalies) == 1
        assert "shadow_copy_deletion" in anomalies[0]["flags"]


# ── TSharkTool tests ──────────────────────────────────────────────────────────

class TestTSharkTool:

    def setup_method(self):
        self.tool = TSharkTool(tshark_binary="tshark")

    def test_build_command_tls_anomaly(self):
        cmd = self.tool.build_command({
            "pcap_path": "/cases/capture.pcap",
            "analysis_type": "tls_anomaly",
        })
        assert "/cases/capture.pcap" in cmd
        assert "-r" in cmd

    def test_build_command_with_packet_limit(self):
        cmd = self.tool.build_command({
            "pcap_path": "/cases/capture.pcap",
            "analysis_type": "tls_anomaly",
            "packet_limit": 50000,
        })
        assert "-c" in cmd
        assert "50000" in cmd

    def test_no_shell_true(self):
        cmd = self.tool.build_command({
            "pcap_path": "/cases/capture.pcap",
            "analysis_type": "dns_beacon",
        })
        assert isinstance(cmd, list)

    def test_dns_beacon_detection(self):
        # Simulate 35 queries to the same domain
        csv_header = "frame.number,frame.time_epoch,ip.src,ip.dst,dns.qry.name,dns.resp.name,dns.flags.response\n"
        rows = "".join(
            f"{i},1700000000.{i},192.168.1.5,8.8.8.8,evil-c2.dyn.com,,0\n"
            for i in range(1, 36)
        )
        result = self.tool.parse_output(csv_header + rows, {"analysis_type": "dns_beacon"})
        anomalies = result["anomalies"]
        assert len(anomalies) == 1
        assert anomalies[0]["domain"] == "evil-c2.dyn.com"
        assert anomalies[0]["query_count"] == 35
        assert "high_frequency_dns_beacon" in anomalies[0]["flags"]
        # Must have artifact_key for traceability
        assert "artifact_key" in anomalies[0]

    def test_ja3_malicious_fingerprint(self):
        csv = (
            "frame.number,frame.time_epoch,ip.src,ip.dst,tcp.dstport,tls.handshake.ja3,tls.handshake.extensions_server_name\n"
            "42,1700000000.0,10.0.0.5,1.2.3.4,443,e7d705a3286e19ea42f587b6b0dd5940,evil.com\n"
        )
        result = self.tool.parse_output(csv, {"analysis_type": "ja3"})
        anomalies = result["anomalies"]
        assert len(anomalies) == 1
        assert "known_malicious_ja3" in anomalies[0]["flags"]
        assert anomalies[0]["frame"] == "42"

    def test_classify_error_invalid_filter(self):
        result = MagicMock()
        result.stderr = "tshark: Invalid filter: syntax error"
        result.exit_code = 1
        result.stdout = ""
        assert self.tool.classify_error(result) == "filter_syntax_error"

    def test_classify_error_file_not_found(self):
        result = MagicMock()
        result.stderr = "tshark: The file 'missing.pcap' doesn't exist"
        result.exit_code = 1
        result.stdout = ""
        assert self.tool.classify_error(result) == "pcap_not_found"


# ── Finding model tests — evidence enforcement ────────────────────────────────

class TestFindingModel:

    def test_finding_requires_artifact(self):
        from models.schemas import Finding, ArtifactRef, Severity
        with pytest.raises(Exception):
            # artifacts min_length=1 — must fail with empty list
            Finding(
                title="Test",
                severity=Severity.HIGH,
                category="TEST",
                description="test",
                artifacts=[],    # violates min_length=1
                confidence=0.9,
            )

    def test_finding_with_artifact_ok(self):
        from models.schemas import Finding, ArtifactRef, Severity
        f = Finding(
            title="Injected PE",
            severity=Severity.CRITICAL,
            category="CODE_INJECTION",
            description="MZ header found in RWX region",
            artifacts=[ArtifactRef(
                source_type="memory_image",
                source_file="/cases/mem.raw",
                offset_or_frame="malfind@VA:0xffff8000:PID:1234",
                plugin_or_filter="windows.malfind",
                raw_excerpt="PID=1234 Protection=PAGE_EXECUTE_READWRITE Hexdump=4d5a9000",
            )],
            confidence=0.95,
        )
        assert f.severity == Severity.CRITICAL
        assert len(f.artifacts) == 1
