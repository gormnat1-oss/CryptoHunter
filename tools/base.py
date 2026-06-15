"""
CryptoHunter Base Tool Wrapper

All forensic tool wrappers inherit from ForensicTool.
Key design choices:
  - argv list (never shell=True) — no command injection possible
  - Hard timeout kills the subprocess; hung tools never stall the agent
  - stdout/stderr fully captured and returned to the caller
  - Exit-code and stderr patterns drive the self-correction engine
"""

from __future__ import annotations

import shlex
import subprocess
import time
from abc import ABC, abstractmethod
from typing import Optional

from models.schemas import ToolParameters, ToolResult, ToolStatus


class ToolExecutionError(Exception):
    """Raised when a tool fails and retries are exhausted."""


class ForensicTool(ABC):
    """
    Abstract base for all forensic CLI wrappers.
    Subclasses implement:
      - `name` property
      - `build_command()` — converts high-level params to an argv list
      - `parse_output()` — structures raw stdout into a dict the LLM can reason on
      - `classify_error()` — maps stderr patterns to human-readable failure reasons
    """

    MAX_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MB stdout cap

    @property
    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    def build_command(self, params: dict) -> list[str]: ...

    @abstractmethod
    def parse_output(self, raw_stdout: str, params: dict) -> dict: ...

    @abstractmethod
    def classify_error(self, result: ToolResult) -> str: ...

    # ── Execution engine ──────────────────────────────────────────────────────

    def execute(
        self,
        params: dict,
        timeout_seconds: int = 300,
        attempt: int = 1,
    ) -> ToolResult:
        """
        Execute the tool as a subprocess and return a ToolResult.
        Never raises — failures are captured in ToolResult.status.
        """
        cmd = self.build_command(params)
        t0 = time.monotonic()

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                # Explicitly no shell=True — prevents injection
            )
            duration_ms = (time.monotonic() - t0) * 1000

            stdout = proc.stdout
            # Truncate massive outputs before handing to LLM
            if len(stdout.encode()) > self.MAX_OUTPUT_BYTES:
                stdout = stdout[: self.MAX_OUTPUT_BYTES].rsplit("\n", 1)[0]
                stdout += "\n[OUTPUT TRUNCATED — full data on disk]"

            status = (
                ToolStatus.SUCCESS
                if proc.returncode == 0 and stdout.strip()
                else ToolStatus.FAILURE
            )

            return ToolResult(
                tool_name=self.name,
                status=status,
                exit_code=proc.returncode,
                stdout=stdout,
                stderr=proc.stderr[:4096],   # keep stderr concise for LLM
                duration_ms=round(duration_ms, 1),
                attempt=attempt,
                command_run=cmd,
            )

        except subprocess.TimeoutExpired:
            duration_ms = (time.monotonic() - t0) * 1000
            return ToolResult(
                tool_name=self.name,
                status=ToolStatus.FAILURE,
                exit_code=-1,
                stdout="",
                stderr=f"TIMEOUT after {timeout_seconds}s",
                duration_ms=round(duration_ms, 1),
                attempt=attempt,
                command_run=cmd,
            )

        except FileNotFoundError:
            return ToolResult(
                tool_name=self.name,
                status=ToolStatus.FAILURE,
                exit_code=-2,
                stdout="",
                stderr=f"BINARY NOT FOUND: {cmd[0]!r}. Is it on PATH?",
                duration_ms=0.0,
                attempt=attempt,
                command_run=cmd,
            )

        except Exception as exc:  # noqa: BLE001
            return ToolResult(
                tool_name=self.name,
                status=ToolStatus.FAILURE,
                exit_code=-99,
                stdout="",
                stderr=f"UNEXPECTED ERROR: {exc}",
                duration_ms=0.0,
                attempt=attempt,
                command_run=cmd,
            )

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def safe_command_str(cmd: list[str]) -> str:
        """Return a safe display string of the command (for logs/audit)."""
        return shlex.join(cmd)

    def describe_for_llm(self) -> dict:
        """Returns a description of this tool suitable for the system prompt."""
        return {
            "name": self.name,
            "description": self.__doc__ or "",
        }
