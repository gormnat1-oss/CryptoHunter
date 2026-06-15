"""
Tests for cryptohunter/tools/forensic_tools.py.

Subprocess calls are mocked so tests run without Volatility or TShark installed.
"""
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from cryptohunter.tools.forensic_tools import (
    ALLOWED_VOL_PLUGINS,
    ToolResult,
    classify_volatility_error,
    run_tshark,
    run_volatility,
)


# ── ToolResult ─────────────────────────────────────────────────────────────────

class TestToolResult:
    def _make(self, success=True, stdout="", stderr="", exit_code=0, duration_ms=10):
        return ToolResult(
            success=success, stdout=stdout, stderr=stderr,
            exit_code=exit_code, duration_ms=duration_ms,
            command=["python3", "/opt/volatility3/vol.py"],
        )

    def test_is_empty_result_true_when_header_only(self):
        r = self._make(stdout="PID\tPPID\tName\n")
        assert r.is_empty_result is True

    def test_is_empty_result_false_when_has_data(self):
        r = self._make(stdout="PID\tPPID\tName\n4\t0\tSystem\n")
        assert r.is_empty_result is False

    def test_is_empty_result_false_on_failure(self):
        r = self._make(success=False, stdout="", exit_code=1)
        assert r.is_empty_result is False

    def test_to_llm_string_contains_exit_code(self):
        r = self._make(exit_code=1, stderr="error here")
        s = r.to_llm_string()
        assert "EXIT_CODE: 1" in s

    def test_to_llm_string_contains_stderr(self):
        r = self._make(exit_code=1, stderr="some error")
        assert "some error" in r.to_llm_string()

    def test_to_llm_string_truncates_long_stdout(self):
        r = self._make(stdout="x" * 10000)
        assert len(r.to_llm_string()) < 12000


# ── run_volatility validation ──────────────────────────────────────────────────

class TestRunVolatilityValidation:
    def test_rejects_unlisted_plugin(self):
        with pytest.raises(ValueError, match="not in allowlist"):
            run_volatility("/fake/mem.raw", "windows.evil.RunShell")

    def test_rejects_unsafe_extra_arg(self):
        with pytest.raises(ValueError, match="Unsafe extra_arg"):
            run_volatility.__wrapped__ if hasattr(run_volatility, "__wrapped__") else None
            # patch file check so we get past the is_file guard
            with patch("cryptohunter.tools.forensic_tools.Path") as mock_path:
                mock_path.return_value.is_file.return_value = True
                run_volatility(
                    "/fake/mem.raw",
                    "windows.pslist.PsList",
                    extra_args=["--flag=$(evil)"],
                )

    def test_file_not_found_returns_error_result(self):
        result = run_volatility("/nonexistent/mem.raw", "windows.pslist.PsList")
        assert result.success is False
        assert result.exit_code == -3
        assert "not found" in result.stderr

    def test_pid_injection_prevention(self):
        """pid must be cast to int; passing a string int still works."""
        with patch("cryptohunter.tools.forensic_tools.Path") as mock_path, \
             patch("cryptohunter.tools.forensic_tools._run") as mock_run:
            mock_path.return_value.is_file.return_value = True
            mock_run.return_value = ToolResult(True, "output", "", 0, 5, [])
            run_volatility("/fake/mem.raw", "windows.pslist.PsList", pid="1234")
            args = mock_run.call_args[0][0]
            # --pid must be followed by the string representation of int(1234)
            assert "--pid" in args
            idx = args.index("--pid")
            assert args[idx + 1] == "1234"

    def test_all_allowed_plugins_pass_whitelist(self):
        """Smoke-test that every whitelisted plugin name doesn't raise on name check."""
        with patch("cryptohunter.tools.forensic_tools.Path") as mock_path, \
             patch("cryptohunter.tools.forensic_tools._run") as mock_run:
            mock_path.return_value.is_file.return_value = True
            mock_run.return_value = ToolResult(True, "", "", 0, 1, [])
            for plugin in ALLOWED_VOL_PLUGINS:
                run_volatility("/fake/mem.raw", plugin)  # must not raise


# ── run_volatility subprocess mocking ─────────────────────────────────────────

class TestRunVolatilitySubprocess:
    def _patch_and_run(self, returncode=0, stdout="output", stderr=""):
        fake = MagicMock()
        fake.returncode = returncode
        fake.stdout = stdout
        fake.stderr = stderr
        with patch("cryptohunter.tools.forensic_tools.Path") as mp, \
             patch("subprocess.run", return_value=fake):
            mp.return_value.is_file.return_value = True
            return run_volatility("/fake/mem.raw", "windows.pslist.PsList")

    def test_success_sets_success_true(self):
        r = self._patch_and_run(returncode=0, stdout="some output")
        assert r.success is True

    def test_nonzero_exit_sets_success_false(self):
        r = self._patch_and_run(returncode=1, stderr="error")
        assert r.success is False
        assert r.exit_code == 1

    def test_timeout_returns_failure(self):
        with patch("cryptohunter.tools.forensic_tools.Path") as mp, \
             patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=[], timeout=5)):
            mp.return_value.is_file.return_value = True
            r = run_volatility("/fake/mem.raw", "windows.pslist.PsList")
        assert r.success is False
        assert "TIMEOUT" in r.stderr

    def test_file_not_found_executable(self):
        with patch("cryptohunter.tools.forensic_tools.Path") as mp, \
             patch("subprocess.run", side_effect=FileNotFoundError("python3 not found")):
            mp.return_value.is_file.return_value = True
            r = run_volatility("/fake/mem.raw", "windows.pslist.PsList")
        assert r.success is False
        assert "not found" in r.stderr.lower()


# ── classify_volatility_error ──────────────────────────────────────────────────

class TestClassifyVolatilityError:
    def _result(self, stderr="", stdout=""):
        return ToolResult(False, stdout, stderr, 1, 0, [])

    def test_profile_mismatch(self):
        r = self._result(stderr="unable to determine os")
        assert classify_volatility_error(r) == "profile_mismatch"

    def test_no_suitable_address_space(self):
        r = self._result(stderr="no suitable address space found")
        assert classify_volatility_error(r) == "profile_mismatch"

    def test_missing_symbol_table(self):
        r = self._result(stderr="unsatisfied requirement for symbol table")
        assert classify_volatility_error(r) == "missing_symbol_table"

    def test_file_not_found_class(self):
        r = self._result(stderr="no such file or directory")
        assert classify_volatility_error(r) == "file_not_found"

    def test_permission_error(self):
        r = self._result(stderr="permission denied")
        assert classify_volatility_error(r) == "permission_error"

    def test_unknown_returns_none(self):
        r = self._result(stderr="some random unexpected error")
        assert classify_volatility_error(r) is None

    def test_case_insensitive(self):
        r = self._result(stderr="Unable To Determine OS")
        assert classify_volatility_error(r) == "profile_mismatch"


# ── run_tshark validation ──────────────────────────────────────────────────────

class TestRunTsharkValidation:
    def test_missing_pcap_returns_error(self):
        result = run_tshark("/nonexistent/capture.pcap")
        assert result.success is False
        assert result.exit_code == -3

    def test_unsafe_display_filter_raises(self):
        with patch("cryptohunter.tools.forensic_tools.Path") as mp:
            mp.return_value.is_file.return_value = True
            with pytest.raises(ValueError, match="Unsafe display filter"):
                run_tshark("/fake/cap.pcap", display_filter="ip.dst==1.1.1.1;$(rm -rf /)")

    def test_unsafe_field_name_raises(self):
        with patch("cryptohunter.tools.forensic_tools.Path") as mp:
            mp.return_value.is_file.return_value = True
            with pytest.raises(ValueError, match="Unsafe field name"):
                run_tshark(
                    "/fake/cap.pcap",
                    fields=["frame.number", "ip.src; bad"],
                    output_format="fields",
                )

    def test_unsafe_statistics_raises(self):
        with patch("cryptohunter.tools.forensic_tools.Path") as mp:
            mp.return_value.is_file.return_value = True
            with pytest.raises(ValueError, match="Unsafe statistics"):
                run_tshark("/fake/cap.pcap", statistics="conv,tcp;$(evil)")

    def test_valid_filter_builds_correct_args(self):
        fake = MagicMock(returncode=0, stdout="", stderr="")
        with patch("cryptohunter.tools.forensic_tools.Path") as mp, \
             patch("subprocess.run", return_value=fake) as mock_run:
            mp.return_value.is_file.return_value = True
            run_tshark("/fake/cap.pcap", display_filter="tcp.port==443")
            args = mock_run.call_args[0][0]
            assert "-Y" in args
            assert "tcp.port==443" in args
