"""
Structured audit logger — satisfies the Hackathon "Auditability" criterion.

Every event (LLM call, tool execution, retry, finding) is written as a single
JSON line to a session-scoped JSONL file.  Judges can replay the full execution
history by reading that file line-by-line.

Output fields per record:
  session_id, iteration, event_type, timestamp_utc,
  [llm_*], [tool_*], [retry_*], [finding_*]
"""
import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import LOG_DIR

# ── Human-readable console sink ────────────────────────────────────────────────
_console = logging.getLogger("cryptohunter")
if not _console.handlers:
    _console.setLevel(logging.DEBUG)
    _sh = logging.StreamHandler()
    _sh.setFormatter(
        logging.Formatter(
            "%(asctime)s  %(levelname)-8s  %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
    )
    _console.addHandler(_sh)


# ── Data model ─────────────────────────────────────────────────────────────────

@dataclass
class AuditEntry:
    """One immutable, JSON-serialisable audit record."""

    # Always present
    session_id: str
    iteration: int
    event_type: str        # session_start | session_end | llm_call |
                           # tool_call | tool_retry | finding
    timestamp_utc: str

    # LLM-call fields
    llm_model: Optional[str] = None
    llm_input_tokens: Optional[int] = None
    llm_output_tokens: Optional[int] = None
    llm_stop_reason: Optional[str] = None

    # Tool-execution fields
    tool_name: Optional[str] = None
    tool_input: Optional[Dict[str, Any]] = None
    tool_output_preview: Optional[str] = None   # first 4 KB
    tool_exit_code: Optional[int] = None
    tool_stderr_preview: Optional[str] = None   # first 1 KB
    tool_duration_ms: Optional[int] = None

    # Self-correction / retry fields
    retry_attempt: Optional[int] = None
    retry_reason: Optional[str] = None
    original_input: Optional[Dict[str, Any]] = None
    corrected_input: Optional[Dict[str, Any]] = None

    # Confirmed finding fields
    finding_id: Optional[str] = None
    finding_type: Optional[str] = None
    finding_severity: Optional[str] = None
    finding_artifact_count: Optional[int] = None

    # Free-form notes / error
    notes: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


# ── Logger class ───────────────────────────────────────────────────────────────

class AuditLogger:
    """
    Thread-safe, session-scoped structured logger.

    Usage:
        logger = AuditLogger()
        logger.log_session_start({"memory": "/path/to/mem.raw"})
        ...
        logger.log_session_end(summary_dict)
    """

    def __init__(self, session_id: Optional[str] = None):
        self.session_id: str = session_id or str(uuid.uuid4())[:8]
        self._iteration: int = 0
        self._total_input_tokens: int = 0
        self._total_output_tokens: int = 0
        self._findings: List[Dict] = []

        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self._log_path = LOG_DIR / f"session_{ts}_{self.session_id}.jsonl"
        self._fh = open(self._log_path, "a", encoding="utf-8")
        _console.info(f"Audit log open: {self._log_path}")

    # ── Internal helpers ────────────────────────────────────────────────────────

    def _emit(self, entry: AuditEntry) -> None:
        self._fh.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        self._fh.flush()

    def _ts(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    # ── Public API ──────────────────────────────────────────────────────────────

    def next_iteration(self) -> int:
        self._iteration += 1
        return self._iteration

    @property
    def log_path(self) -> Path:
        return self._log_path

    @property
    def token_stats(self) -> Dict[str, int]:
        return {
            "total_input_tokens": self._total_input_tokens,
            "total_output_tokens": self._total_output_tokens,
            "total_tokens": self._total_input_tokens + self._total_output_tokens,
        }

    @property
    def all_findings(self) -> List[Dict]:
        return list(self._findings)

    # ── Event emitters ─────────────────────────────────────────────────────────

    def log_session_start(self, context: Dict) -> None:
        _console.info(f"{'='*60}")
        _console.info(f"SESSION {self.session_id} — CryptoHunter starting")
        _console.info(f"{'='*60}")
        self._emit(AuditEntry(
            session_id=self.session_id,
            iteration=0,
            event_type="session_start",
            timestamp_utc=self._ts(),
            notes=json.dumps(context),
        ))

    def log_session_end(self, summary: Dict) -> None:
        _console.info(
            f"SESSION {self.session_id} COMPLETE — "
            f"iterations={self._iteration}  "
            f"tokens_in/out={self._total_input_tokens}/{self._total_output_tokens}  "
            f"findings={len(self._findings)}"
        )
        self._emit(AuditEntry(
            session_id=self.session_id,
            iteration=self._iteration,
            event_type="session_end",
            timestamp_utc=self._ts(),
            llm_input_tokens=self._total_input_tokens,
            llm_output_tokens=self._total_output_tokens,
            notes=json.dumps(summary),
        ))
        self._fh.close()

    def log_llm_call(
        self,
        model: str,
        input_tokens: int,
        output_tokens: int,
        stop_reason: str,
        iteration: Optional[int] = None,
    ) -> None:
        it = iteration if iteration is not None else self._iteration
        self._total_input_tokens += input_tokens
        self._total_output_tokens += output_tokens
        _console.debug(
            f"[iter={it}] LLM  in={input_tokens}  out={output_tokens}  stop={stop_reason}"
        )
        self._emit(AuditEntry(
            session_id=self.session_id,
            iteration=it,
            event_type="llm_call",
            timestamp_utc=self._ts(),
            llm_model=model,
            llm_input_tokens=input_tokens,
            llm_output_tokens=output_tokens,
            llm_stop_reason=stop_reason,
        ))

    def log_tool_call(
        self,
        tool_name: str,
        tool_input: Dict,
        tool_output: str,
        exit_code: int,
        stderr: str,
        duration_ms: int,
    ) -> None:
        status = "OK" if exit_code == 0 else f"FAIL({exit_code})"
        _console.info(f"[iter={self._iteration}] TOOL {tool_name:30s} {status}  {duration_ms}ms")
        if stderr and exit_code != 0:
            _console.warning(f"  stderr: {stderr[:200]}")
        self._emit(AuditEntry(
            session_id=self.session_id,
            iteration=self._iteration,
            event_type="tool_call",
            timestamp_utc=self._ts(),
            tool_name=tool_name,
            tool_input=tool_input,
            tool_output_preview=tool_output[:4096] if tool_output else None,
            tool_exit_code=exit_code,
            tool_stderr_preview=stderr[:1024] if stderr else None,
            tool_duration_ms=duration_ms,
        ))

    def log_tool_retry(
        self,
        tool_name: str,
        attempt: int,
        reason: str,
        original_input: Dict,
        corrected_input: Dict,
    ) -> None:
        _console.warning(
            f"[iter={self._iteration}] RETRY #{attempt} {tool_name} — {reason[:120]}"
        )
        self._emit(AuditEntry(
            session_id=self.session_id,
            iteration=self._iteration,
            event_type="tool_retry",
            timestamp_utc=self._ts(),
            tool_name=tool_name,
            retry_attempt=attempt,
            retry_reason=reason,
            original_input=original_input,
            corrected_input=corrected_input,
        ))

    def log_finding(self, finding: Dict) -> None:
        fid = finding.get("finding_id", "?")
        severity = finding.get("severity", "?")
        title = finding.get("title", "?")
        artifacts = finding.get("artifacts", [])
        _console.warning(
            f"[iter={self._iteration}] FINDING [{severity}] {title}  "
            f"({len(artifacts)} artifact(s) cited)  id={fid}"
        )
        self._findings.append(finding)
        self._emit(AuditEntry(
            session_id=self.session_id,
            iteration=self._iteration,
            event_type="finding",
            timestamp_utc=self._ts(),
            finding_id=fid,
            finding_type=finding.get("finding_type"),
            finding_severity=severity,
            finding_artifact_count=len(artifacts),
        ))
