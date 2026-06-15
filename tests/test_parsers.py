"""Tests for cryptohunter/tools/parsers.py — pure unit tests, no subprocess calls."""
import pytest

from cryptohunter.tools.parsers import (
    flag_suspicious_connections,
    parse_cmdline,
    parse_malfind,
    parse_netscan,
    parse_pslist,
    parse_tshark_fields,
)
from tests.conftest import (
    CMDLINE_OUTPUT,
    MALFIND_OUTPUT,
    NETSCAN_OUTPUT,
    PSLIST_OUTPUT,
    TSHARK_FIELDS_OUTPUT,
)


# ── parse_pslist ───────────────────────────────────────────────────────────────

class TestParsePslist:
    def test_returns_list_of_dicts(self):
        result = parse_pslist(PSLIST_OUTPUT)
        assert isinstance(result, list)
        assert len(result) == 4

    def test_offset_present_as_artifact_citation(self):
        result = parse_pslist(PSLIST_OUTPUT)
        for r in result:
            assert "offset" in r, "EPROCESS offset must be present for artifact citation"

    def test_pid_parsed_as_int(self):
        result = parse_pslist(PSLIST_OUTPUT)
        pids = [r["pid"] for r in result if r["pid"] is not None]
        assert all(isinstance(p, int) for p in pids)

    def test_known_process_present(self):
        result = parse_pslist(PSLIST_OUTPUT)
        names = [r["process_name"] for r in result]
        assert "System" in names
        assert "notepad.exe" in names

    def test_empty_input_returns_empty_list(self):
        assert parse_pslist("") == []

    def test_header_only_returns_empty_list(self):
        assert parse_pslist("PID\tPPID\tImageFileName\tOffset(V)\n") == []

    def test_source_plugin_tagged(self):
        result = parse_pslist(PSLIST_OUTPUT)
        assert all(r["source_plugin"] == "windows.pslist.PsList" for r in result)


# ── parse_malfind ──────────────────────────────────────────────────────────────

class TestParseMalfind:
    def test_returns_two_records(self):
        result = parse_malfind(MALFIND_OUTPUT)
        assert len(result) == 2

    def test_virtual_address_present(self):
        result = parse_malfind(MALFIND_OUTPUT)
        for r in result:
            assert "virtual_address" in r

    def test_rwx_protection_parsed(self):
        result = parse_malfind(MALFIND_OUTPUT)
        protections = [r["protection"] for r in result]
        assert all("PAGE_EXECUTE_READWRITE" in p for p in protections)

    def test_pid_is_int(self):
        result = parse_malfind(MALFIND_OUTPUT)
        assert all(isinstance(r["pid"], int) for r in result)

    def test_artifact_type_set(self):
        result = parse_malfind(MALFIND_OUTPUT)
        assert all(r["artifact_type"] == "injected_memory_region" for r in result)

    def test_empty_input(self):
        assert parse_malfind("") == []


# ── parse_netscan ──────────────────────────────────────────────────────────────

class TestParseNetscan:
    def test_returns_three_records(self):
        result = parse_netscan(NETSCAN_OUTPUT)
        assert len(result) == 3

    def test_memory_offset_present(self):
        result = parse_netscan(NETSCAN_OUTPUT)
        for r in result:
            assert "memory_offset" in r
            assert r["memory_offset"].startswith("0x")

    def test_protocol_parsed(self):
        result = parse_netscan(NETSCAN_OUTPUT)
        protos = {r["protocol"] for r in result}
        assert "TCPv4" in protos
        assert "UDPv4" in protos

    def test_foreign_address_present(self):
        result = parse_netscan(NETSCAN_OUTPUT)
        assert any("185.220.101.45" in r["foreign_address"] for r in result)

    def test_empty_input(self):
        assert parse_netscan("") == []


# ── parse_cmdline ──────────────────────────────────────────────────────────────

class TestParseCmdline:
    def test_returns_three_records(self):
        result = parse_cmdline(CMDLINE_OUTPUT)
        assert len(result) == 3

    def test_vssadmin_cmdline_captured(self):
        result = parse_cmdline(CMDLINE_OUTPUT)
        cmdlines = [r["cmdline"] for r in result]
        assert any("vssadmin delete shadows" in c for c in cmdlines)

    def test_pid_is_int(self):
        result = parse_cmdline(CMDLINE_OUTPUT)
        assert all(isinstance(r["pid"], int) for r in result)

    def test_artifact_type(self):
        result = parse_cmdline(CMDLINE_OUTPUT)
        assert all(r["artifact_type"] == "process_cmdline" for r in result)

    def test_empty_input(self):
        assert parse_cmdline("") == []


# ── parse_tshark_fields ────────────────────────────────────────────────────────

class TestParseTsharkFields:
    FIELDS = ["frame.number", "ip.src", "ip.dst", "tcp.dstport", "frame.len"]

    def test_returns_three_frames(self):
        result = parse_tshark_fields(TSHARK_FIELDS_OUTPUT, self.FIELDS)
        assert len(result) == 3

    def test_frame_number_present(self):
        result = parse_tshark_fields(TSHARK_FIELDS_OUTPUT, self.FIELDS)
        for r in result:
            assert "frame.number" in r

    def test_artifact_type_set_to_pcap_frame(self):
        result = parse_tshark_fields(TSHARK_FIELDS_OUTPUT, self.FIELDS)
        assert all(r["artifact_type"] == "pcap_frame" for r in result)

    def test_suspicious_dst_ip_present(self):
        result = parse_tshark_fields(TSHARK_FIELDS_OUTPUT, self.FIELDS)
        dsts = [r.get("ip.dst") for r in result]
        assert "185.220.101.45" in dsts

    def test_empty_input(self):
        result = parse_tshark_fields("", self.FIELDS)
        assert result == []


# ── flag_suspicious_connections ────────────────────────────────────────────────

class TestFlagSuspiciousConnections:
    def _base_connections(self):
        return parse_netscan(NETSCAN_OUTPUT)

    def test_flags_suspicious_port(self):
        conns = self._base_connections()
        flagged = flag_suspicious_connections(conns)
        assert any("suspicious_port:4444" in r.get("suspicion_reasons", []) for r in flagged)

    def test_flags_known_bad_ip(self):
        conns = self._base_connections()
        flagged = flag_suspicious_connections(conns, known_bad_ips=["185.220.101.45"])
        assert any("known_bad_ip:185.220.101.45" in r.get("suspicion_reasons", []) for r in flagged)

    def test_clean_connection_not_flagged(self):
        conns = [{"foreign_address": "8.8.8.8:443", "protocol": "TCPv4", "memory_offset": "0x0", "state": "ESTABLISHED", "pid": 4, "owner_process": "svchost.exe", "artifact_type": "network_connection", "source_plugin": "windows.netscan.NetScan"}]
        flagged = flag_suspicious_connections(conns)
        assert flagged == []

    def test_empty_input(self):
        assert flag_suspicious_connections([]) == []

    def test_flagged_entry_preserves_original_fields(self):
        conns = self._base_connections()
        flagged = flag_suspicious_connections(conns)
        for r in flagged:
            assert "memory_offset" in r
            assert "protocol" in r
