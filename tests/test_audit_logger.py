"""Tests for cryptohunter/audit/logger.py — verifies JSONL output and token tracking."""
import json
import os
from pathlib import Path

import pytest

# Patch LOG_DIR to tmp before importing logger so no real logs directory is needed
import tempfile
_TMP_LOG_DIR = Path(tempfile.mkdtemp())

import cryptohunter.config as _cfg
_cfg.LOG_DIR = _TMP_LOG_DIR  # redirect before logger module caches the path

from cryptohunter.audit.logger import AuditEntry, AuditLogger


def _read_jsonl(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture
def logger():
    al = AuditLogger.__new__(AuditLogger)
    # Re-init manually so it uses the patched LOG_DIR
    import uuid
    from datetime import datetime, timezone
    al.session_id = "test01"
    al._iteration = 0
    al._total_input_tokens = 0
    al._total_output_tokens = 0
    al._findings = []
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    al._log_path = _TMP_LOG_DIR / f"session_{ts}_{al.session_id}.jsonl"
    al._fh = open(al._log_path, "a", encoding="utf-8")
    yield al
    if not al._fh.closed:
        al._fh.close()


class TestAuditEntry:
    def test_to_dict_strips_none_values(self):
        entry = AuditEntry(
            session_id="s1", iteration=1, event_type="llm_call",
            timestamp_utc="2024-01-01T00:00:00Z",
            llm_model="claude-sonnet-4-6",
        )
        d = entry.to_dict()
        assert "llm_model" in d
        assert "tool_name" not in d  # None field stripped
        assert "finding_id" not in d

    def test_to_dict_keeps_all_set_fields(self):
        entry = AuditEntry(
            session_id="s1", iteration=2, event_type="tool_call",
            timestamp_utc="2024-01-01T00:00:00Z",
            tool_name="volatility:windows.pslist.PsList",
            tool_exit_code=0,
            tool_duration_ms=250,
        )
        d = entry.to_dict()
        assert d["tool_name"] == "volatility:windows.pslist.PsList"
        assert d["tool_exit_code"] == 0
        assert d["tool_duration_ms"] == 250


class TestAuditLoggerSessionEvents:
    def test_session_start_writes_jsonl(self, logger):
        logger.log_session_start({"memory_path": "/test/mem.raw"})
        records = _read_jsonl(logger.log_path)
        assert len(records) == 1
        assert records[0]["event_type"] == "session_start"
        assert records[0]["session_id"] == "test01"

    def test_session_end_writes_jsonl(self, logger):
        logger.log_session_start({})
        logger.log_session_end({"status": "complete"})
        records = _read_jsonl(logger.log_path)
        assert records[-1]["event_type"] == "session_end"
        logger._fh = open(logger.log_path, "a")  # reopen so fixture cleanup works


class TestTokenAccumulation:
    def test_tokens_accumulate_across_calls(self, logger):
        logger.log_llm_call("model", 100, 50, "tool_use", iteration=1)
        logger.log_llm_call("model", 200, 75, "end_turn", iteration=2)
        stats = logger.token_stats
        assert stats["total_input_tokens"] == 300
        assert stats["total_output_tokens"] == 125
        assert stats["total_tokens"] == 425

    def test_initial_token_stats_are_zero(self, logger):
        stats = logger.token_stats
        assert stats["total_tokens"] == 0


class TestToolCallLogging:
    def test_tool_call_written_to_jsonl(self, logger):
        logger.log_tool_call(
            tool_name="volatility:windows.pslist.PsList",
            tool_input={"plugin": "windows.pslist.PsList"},
            tool_output="PID\tName\n4\tSystem\n",
            exit_code=0,
            stderr="",
            duration_ms=142,
        )
        records = _read_jsonl(logger.log_path)
        assert records[-1]["event_type"] == "tool_call"
        assert records[-1]["tool_name"] == "volatility:windows.pslist.PsList"
        assert records[-1]["tool_exit_code"] == 0

    def test_tool_output_truncated_to_4096(self, logger):
        logger.log_tool_call(
            tool_name="tshark", tool_input={},
            tool_output="x" * 10000, exit_code=0, stderr="", duration_ms=5,
        )
        records = _read_jsonl(logger.log_path)
        assert len(records[-1]["tool_output_preview"]) <= 4096


class TestRetryLogging:
    def test_retry_event_written(self, logger):
        logger.log_tool_retry(
            tool_name="volatility:windows.pslist.PsList",
            attempt=1,
            reason="profile_mismatch",
            original_input={"plugin": "wrong"},
            corrected_input={"plugin": "windows.pslist.PsList"},
        )
        records = _read_jsonl(logger.log_path)
        rec = records[-1]
        assert rec["event_type"] == "tool_retry"
        assert rec["retry_attempt"] == 1
        assert rec["retry_reason"] == "profile_mismatch"


class TestFindingLogging:
    def test_finding_written_to_jsonl(self, logger):
        logger.log_finding({
            "finding_id": "abc123",
            "title": "RWX injection",
            "finding_type": "injected_code",
            "severity": "CRITICAL",
            "artifacts": [{"type": "memory_offset", "value": "0x400000"}],
        })
        records = _read_jsonl(logger.log_path)
        rec = records[-1]
        assert rec["event_type"] == "finding"
        assert rec["finding_id"] == "abc123"
        assert rec["finding_severity"] == "CRITICAL"
        assert rec["finding_artifact_count"] == 1

    def test_finding_added_to_internal_list(self, logger):
        logger.log_finding({"finding_id": "x", "title": "T", "severity": "HIGH", "artifacts": []})
        assert len(logger.all_findings) == 1


class TestIterationCounter:
    def test_next_iteration_increments(self, logger):
        assert logger.next_iteration() == 1
        assert logger.next_iteration() == 2
        assert logger.next_iteration() == 3
