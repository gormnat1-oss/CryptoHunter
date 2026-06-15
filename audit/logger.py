"""
CryptoHunter Structured Audit Logger

Writes NDJSON (newline-delimited JSON) so that:
  1. Judges can `jq` the file and trace any finding back to its exact
     tool call, LLM thought, and artifact reference.
  2. `cat audit.ndjson | python -m json.tool` validates every entry.
  3. The file never holds partial records — each write is atomic (one line).

Auditability criteria fulfilled here:
  - Full tool stdin/stdout captured per iteration
  - Token usage logged per LLM call
  - Self-correction events are their own typed entries
  - Timestamps are UTC ISO-8601
  - Session ID ties every entry back to a single investigation run
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from models.schemas import (
    AgentIteration,
    AuditEntry,
    CorrectionAttempt,
    Finding,
    InvestigativeReport,
)


class AuditLogger:
    """
    Thread-safe NDJSON audit logger.
    One file per investigation session; each entry is a complete AuditEntry.
    """

    def __init__(self, output_dir: str = "/var/log/cryptohunter") -> None:
        self.session_id: str = str(uuid.uuid4())
        self._lock = threading.Lock()

        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.log_path = out_path / f"session_{ts}_{self.session_id[:8]}.ndjson"
        self._fh = self.log_path.open("a", encoding="utf-8")

        # Write session header as first entry
        self._write_raw({
            "entry_id": str(uuid.uuid4()),
            "session_id": self.session_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "session_start",
            "extra": {
                "log_path": str(self.log_path),
            },
        })

    # ── Public API ────────────────────────────────────────────────────────────

    def log_iteration(self, iteration: AgentIteration) -> None:
        """Record a complete ReAct loop iteration."""
        entry = AuditEntry(
            session_id=self.session_id,
            event_type="iteration",
            iteration=iteration,
        )
        self._write(entry)

    def log_correction(
        self,
        correction: CorrectionAttempt,
        context: Optional[dict[str, Any]] = None,
    ) -> None:
        """
        Record one self-correction cycle.
        This is the primary auditability hook for the self-correction criterion —
        judges can see exactly what failed and how the agent adapted.
        """
        entry = AuditEntry(
            session_id=self.session_id,
            event_type="self_correction",
            correction=correction,
            extra=context or {},
        )
        self._write(entry)

    def log_finding(self, finding: Finding, iteration_number: int) -> None:
        """Record a confirmed finding with its full artifact chain."""
        entry = AuditEntry(
            session_id=self.session_id,
            event_type="finding_confirmed",
            finding=finding,
            extra={"iteration_number": iteration_number},
        )
        self._write(entry)

    def log_rag_query(
        self,
        query_text: str,
        results: list[dict[str, Any]],
        iteration_number: int,
    ) -> None:
        """Record every RAG lookup so judges can verify enrichment is evidence-based."""
        entry = AuditEntry(
            session_id=self.session_id,
            event_type="rag_query",
            extra={
                "query_text": query_text,
                "result_count": len(results),
                "top_results": results[:5],
                "iteration_number": iteration_number,
            },
        )
        self._write(entry)

    def log_llm_call(
        self,
        direction: str,          # "request" | "response"
        messages: list[dict],
        model: str,
        usage: Optional[dict] = None,
        iteration_number: int = 0,
    ) -> None:
        """
        Capture raw LLM I/O.  The messages list is sanitised to remove
        any tool_result blobs > 4 KB to keep the log manageable.
        """
        sanitised = []
        for m in messages:
            if isinstance(m.get("content"), list):
                parts = []
                for part in m["content"]:
                    if part.get("type") == "tool_result" and len(
                        str(part.get("content", ""))
                    ) > 4096:
                        parts.append({**part, "content": "<truncated>"})
                    else:
                        parts.append(part)
                sanitised.append({**m, "content": parts})
            else:
                sanitised.append(m)

        entry = AuditEntry(
            session_id=self.session_id,
            event_type=f"llm_{direction}",
            extra={
                "model": model,
                "messages": sanitised,
                "usage": usage or {},
                "iteration_number": iteration_number,
            },
        )
        self._write(entry)

    def log_report(self, report: InvestigativeReport) -> None:
        """Final entry — the complete investigative report."""
        entry = AuditEntry(
            session_id=self.session_id,
            event_type="report_generated",
            extra={
                "report_id": report.report_id,
                "overall_severity": report.overall_severity.value,
                "finding_count": len(report.findings),
                "correction_count": report.total_corrections,
                "total_tokens": report.total_tokens,
                "summary_excerpt": report.executive_summary[:500],
            },
        )
        self._write(entry)

    def log_error(self, error: str, context: dict[str, Any]) -> None:
        """Capture agent-level errors that don't fit other categories."""
        entry = AuditEntry(
            session_id=self.session_id,
            event_type="agent_error",
            extra={"error": error, **context},
        )
        self._write(entry)

    def close(self) -> str:
        """Flush, close, and return the path to the completed audit log."""
        with self._lock:
            self._write_raw({
                "entry_id": str(uuid.uuid4()),
                "session_id": self.session_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": "session_end",
                "extra": {"log_path": str(self.log_path)},
            })
            self._fh.flush()
            self._fh.close()
        return str(self.log_path)

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _write(self, entry: AuditEntry) -> None:
        self._write_raw(
            json.loads(entry.model_dump_json())
        )

    def _write_raw(self, obj: dict[str, Any]) -> None:
        """Atomic single-line write — file is always parseable mid-run."""
        line = json.dumps(obj, default=str, ensure_ascii=False)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()


# ── Convenience: pretty-print a session log for human review ─────────────────

def replay_session(log_path: str) -> None:
    """
    Print a human-readable summary of every audit entry.
    Run after the session:  python -c "from audit.logger import replay_session; replay_session('path/to/log')"
    """
    from rich.console import Console
    from rich.table import Table

    console = Console()
    table = Table(title=f"Audit Replay: {log_path}", show_lines=True)
    table.add_column("#", style="dim")
    table.add_column("Timestamp")
    table.add_column("Event")
    table.add_column("Details")

    with open(log_path, encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            entry = json.loads(line)
            detail = ""
            et = entry.get("event_type", "")
            if et == "iteration":
                it = entry.get("iteration", {})
                detail = f"Phase={it.get('phase')} Tool={it.get('selected_tool')} Findings={len(it.get('new_findings', []))}"
            elif et == "self_correction":
                c = entry.get("correction", {})
                detail = f"Attempt #{c.get('attempt_number')} — {c.get('failure_reason', '')[:80]}"
            elif et == "finding_confirmed":
                f = entry.get("finding", {})
                detail = f"[{f.get('severity')}] {f.get('title', '')}"
            elif et == "llm_request":
                detail = f"model={entry.get('extra', {}).get('model')} tokens={entry.get('extra', {}).get('usage', {})}"
            table.add_row(
                str(i),
                entry.get("timestamp", "")[:19],
                et,
                detail,
            )

    console.print(table)
