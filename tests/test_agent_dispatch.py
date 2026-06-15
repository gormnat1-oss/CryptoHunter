"""
Tests for CryptoHunterAgent dispatch, self-correction engine, and helper logic.

The Anthropic client and all subprocess calls are mocked so no real API key,
Volatility, or TShark installation is required.
"""
import json
from unittest.mock import MagicMock, patch, call

import pytest

from cryptohunter.agent import (
    CryptoHunterAgent,
    _extract_field,
    _extract_section,
)


# ── Shared factory ─────────────────────────────────────────────────────────────

def _make_agent(tmp_path, monkeypatch):
    """Create a CryptoHunterAgent with all external I/O mocked."""
    mem = tmp_path / "mem.raw"
    mem.write_bytes(b"\x00" * 64)

    monkeypatch.setattr("cryptohunter.rag.qdrant_store._QDRANT_OK", False)
    monkeypatch.setattr("cryptohunter.rag.qdrant_store._ST_OK", False)

    with patch("cryptohunter.agent.anthropic.Anthropic") as mock_anthropic_cls:
        mock_client = MagicMock()
        mock_anthropic_cls.return_value = mock_client

        # Redirect log writes to tmp
        import cryptohunter.config as cfg
        monkeypatch.setattr(cfg, "LOG_DIR", tmp_path)

        agent = CryptoHunterAgent(
            memory_path=str(mem),
            session_id="test-sess",
        )
        agent._client = mock_client
        return agent, mock_client


# ── _extract_field ─────────────────────────────────────────────────────────────

class TestExtractField:
    def test_extracts_exit_code(self):
        text = "EXIT_CODE: 1\nDURATION_MS: 50\nSTDOUT:\nhello"
        assert _extract_field(text, "EXIT_CODE:") == "1"

    def test_returns_unknown_when_label_missing(self):
        assert _extract_field("nothing here", "EXIT_CODE:") == "unknown"

    def test_handles_multiple_lines(self):
        text = "DURATION_MS: 100\nEXIT_CODE: 0\nSTDOUT:\ndata"
        assert _extract_field(text, "EXIT_CODE:") == "0"


# ── _extract_section ───────────────────────────────────────────────────────────

class TestExtractSection:
    def test_returns_content_after_marker(self):
        text = "PREFIX\nSTDERR:\nsome error\nmore"
        assert "some error" in _extract_section(text, "STDERR:")

    def test_returns_empty_when_marker_absent(self):
        assert _extract_section("no marker here", "STDERR:") == ""

    def test_strips_leading_whitespace(self):
        result = _extract_section("STDERR:   trimmed", "STDERR:")
        assert result == "trimmed"


# ── _dispatch ─────────────────────────────────────────────────────────────────

class TestDispatch:
    def test_unknown_tool_returns_error(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        result, success = agent._dispatch("nonexistent_tool", {})
        assert success is False
        assert "Unknown tool" in result

    def test_record_finding_dispatch(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        inp = {
            "title": "Test finding",
            "finding_type": "injected_code",
            "severity": "HIGH",
            "description": "desc",
            "artifacts": [{"type": "memory_offset", "value": "0x400000"}],
            "mitre_attack": ["T1055"],
        }
        result, success = agent._dispatch("record_finding", inp)
        assert success is True
        assert "Finding recorded" in result
        assert len(agent._findings) == 1

    def test_record_finding_assigns_id(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        inp = {
            "title": "T", "finding_type": "injected_code", "severity": "LOW",
            "description": "d", "artifacts": [{"type": "x", "value": "y"}],
            "mitre_attack": [],
        }
        agent._dispatch("record_finding", inp)
        assert "finding_id" in agent._findings[0]

    def test_tshark_without_pcap_returns_error(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        result, success = agent._dispatch("run_tshark_analysis", {"display_filter": "tcp"})
        assert success is False
        assert "No PCAP" in result

    def test_rag_dispatch_returns_success(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        result, success = agent._dispatch("query_threat_intelligence", {"query": "vssadmin shadow", "top_k": 3})
        assert success is True

    def test_volatility_dispatch_invalid_plugin(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        result, success = agent._dispatch(
            "run_volatility_plugin",
            {"plugin": "windows.evil.Shell"},
        )
        assert success is False
        assert "VALIDATION_ERROR" in result


# ── _parse_vol ────────────────────────────────────────────────────────────────

class TestParseVol:
    def test_malfind_plugin_uses_malfind_parser(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        from tests.conftest import MALFIND_OUTPUT
        result = agent._parse_vol("windows.malfind.Malfind", MALFIND_OUTPUT)
        assert len(result) == 2
        assert all("virtual_address" in r for r in result)

    def test_pslist_plugin_uses_pslist_parser(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        from tests.conftest import PSLIST_OUTPUT
        result = agent._parse_vol("windows.pslist.PsList", PSLIST_OUTPUT)
        assert len(result) == 4

    def test_netscan_flags_suspicious(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        from tests.conftest import NETSCAN_OUTPUT
        result = agent._parse_vol("windows.netscan.NetScan", NETSCAN_OUTPUT)
        flagged = [r for r in result if r.get("flagged")]
        assert len(flagged) >= 1  # port 4444 should be flagged

    def test_unknown_plugin_returns_empty_list(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        result = agent._parse_vol("windows.handles.Handles", "some output")
        assert result == []


# ── _handle_finalize ──────────────────────────────────────────────────────────

class TestHandleFinalize:
    def test_narrative_populated_after_finalize(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        # Pre-populate one finding
        agent._findings = [{
            "finding_id": "aa",
            "title": "Test",
            "finding_type": "injected_code",
            "severity": "HIGH",
            "description": "desc",
            "artifacts": [{"type": "memory_offset", "value": "0x1000"}],
            "mitre_attack": ["T1055"],
        }]
        inp = {
            "executive_summary": "System compromised.",
            "incident_classification": "Ransomware Confirmed",
            "confidence_level": "HIGH",
            "recommended_actions": ["Isolate"],
            "create_jira_ticket": False,
        }
        result, success = agent._dispatch("finalize_investigation", inp)
        assert success is True
        assert agent._narrative is not None
        assert agent._narrative["incident_classification"] == "Ransomware Confirmed"
        assert agent._narrative["total_findings"] == 1

    def test_jira_skipped_when_flag_false(self, tmp_path, monkeypatch):
        agent, _ = _make_agent(tmp_path, monkeypatch)
        agent._findings = []
        inp = {
            "executive_summary": "Clean.",
            "incident_classification": "No Threat Detected",
            "confidence_level": "HIGH",
            "recommended_actions": [],
            "create_jira_ticket": False,
        }
        _, _ = agent._dispatch("finalize_investigation", inp)
        assert agent._narrative["jira"]["status"] == "skipped"


# ── _execute_with_self_correction ─────────────────────────────────────────────

class TestSelfCorrection:
    def test_succeeds_on_first_attempt_no_retry(self, tmp_path, monkeypatch):
        agent, mock_client = _make_agent(tmp_path, monkeypatch)

        with patch.object(agent, "_dispatch", return_value=("Success output", True)) as mock_dispatch:
            result = agent._execute_with_self_correction("record_finding", {"title": "T"})

        assert "Success output" in result
        assert mock_dispatch.call_count == 1
        mock_client.messages.create.assert_not_called()  # no correction LLM call needed

    def test_retries_on_failure_and_succeeds(self, tmp_path, monkeypatch):
        agent, mock_client = _make_agent(tmp_path, monkeypatch)

        # First call fails, second succeeds
        dispatch_side_effects = [
            ("EXIT_CODE: 1\nSTDERR:\nunable to determine os", False),
            ("Success after retry", True),
        ]
        call_count = {"n": 0}

        def mock_dispatch(tool_name, inp):
            n = call_count["n"]
            call_count["n"] += 1
            return dispatch_side_effects[n]

        # Mock the correction LLM call
        correction_response = MagicMock()
        correction_response.content = [MagicMock(text='{"plugin": "windows.pslist.PsList"}')]
        correction_response.usage = MagicMock(input_tokens=100, output_tokens=50)
        correction_response.stop_reason = "end_turn"
        mock_client.messages.create.return_value = correction_response

        with patch.object(agent, "_dispatch", side_effect=mock_dispatch):
            result = agent._execute_with_self_correction(
                "run_volatility_plugin",
                {"plugin": "wrong.plugin"},
            )

        assert "Success after retry" in result
        mock_client.messages.create.assert_called_once()

    def test_exhausts_retries_returns_tool_exhausted(self, tmp_path, monkeypatch):
        from cryptohunter.config import MAX_TOOL_RETRIES
        agent, mock_client = _make_agent(tmp_path, monkeypatch)

        correction_response = MagicMock()
        correction_response.content = [MagicMock(text='{"plugin": "windows.pslist.PsList"}')]
        correction_response.usage = MagicMock(input_tokens=50, output_tokens=20)
        correction_response.stop_reason = "end_turn"
        mock_client.messages.create.return_value = correction_response

        with patch.object(agent, "_dispatch", return_value=("EXIT_CODE: 1\nSTDERR:\nfatal error", False)) as mock_dispatch:
            result = agent._execute_with_self_correction(
                "run_volatility_plugin",
                {"plugin": "windows.pslist.PsList"},
            )
            # check call count inside the with block while mock is still active
            assert mock_dispatch.call_count == MAX_TOOL_RETRIES

        assert "TOOL_EXHAUSTED" in result

    def test_correction_parse_failure_aborts_gracefully(self, tmp_path, monkeypatch):
        agent, mock_client = _make_agent(tmp_path, monkeypatch)

        correction_response = MagicMock()
        correction_response.content = [MagicMock(text="not valid json {{{{")]
        correction_response.usage = MagicMock(input_tokens=50, output_tokens=10)
        correction_response.stop_reason = "end_turn"
        mock_client.messages.create.return_value = correction_response

        with patch.object(agent, "_dispatch", return_value=("EXIT_CODE: 1\nSTDERR:\nerror", False)):
            result = agent._execute_with_self_correction(
                "run_volatility_plugin",
                {"plugin": "windows.pslist.PsList"},
            )

        assert "SELF_CORRECTION_PARSE_FAILURE" in result

    def test_correction_strips_markdown_fences(self, tmp_path, monkeypatch):
        """Claude sometimes wraps JSON in ```json fences despite the prompt."""
        agent, mock_client = _make_agent(tmp_path, monkeypatch)

        dispatch_calls = {"n": 0}

        def side_effect(tool_name, inp):
            n = dispatch_calls["n"]
            dispatch_calls["n"] += 1
            if n == 0:
                return ("EXIT_CODE: 1\nSTDERR:\nunable to determine os", False)
            return ("fixed", True)

        correction_response = MagicMock()
        correction_response.content = [MagicMock(
            text='```json\n{"plugin": "windows.pslist.PsList"}\n```'
        )]
        correction_response.usage = MagicMock(input_tokens=80, output_tokens=30)
        correction_response.stop_reason = "end_turn"
        mock_client.messages.create.return_value = correction_response

        with patch.object(agent, "_dispatch", side_effect=side_effect):
            result = agent._execute_with_self_correction(
                "run_volatility_plugin",
                {"plugin": "bad.plugin"},
            )

        assert result == "fixed"
