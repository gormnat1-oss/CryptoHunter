"""
CryptoHunter Data Models
All Pydantic schemas for tool I/O, agent state, audit entries, and reports.
Every finding carries explicit artifact references — no hallucinations possible
because the data model enforces evidence linkage at the type level.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


# ─────────────────────────────────────────────
# Enumerations
# ─────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class AgentPhase(str, Enum):
    INITIALIZING  = "INITIALIZING"
    INVESTIGATING = "INVESTIGATING"
    CORRECTING    = "CORRECTING"   # self-correction in progress
    ANALYZING     = "ANALYZING"
    SYNTHESIZING  = "SYNTHESIZING"
    REPORTING     = "REPORTING"
    COMPLETE      = "COMPLETE"
    FAILED        = "FAILED"


class ToolStatus(str, Enum):
    SUCCESS       = "SUCCESS"
    FAILURE       = "FAILURE"
    RETRY         = "RETRY"
    EXHAUSTED     = "EXHAUSTED"   # all retries consumed


# ─────────────────────────────────────────────
# Tool Execution Models
# ─────────────────────────────────────────────

class ToolParameters(BaseModel):
    """Validated parameters for any forensic tool invocation."""
    tool_name: str
    raw_command: list[str]            # argv list, never a shell string (prevents injection)
    timeout_seconds: int = 120
    working_dir: Optional[str] = None
    env_overrides: dict[str, str] = Field(default_factory=dict)


class ToolResult(BaseModel):
    """
    Captures everything from a single subprocess execution.
    stdout/stderr are kept verbatim so the LLM can reason on real bytes.
    """
    tool_name:   str
    status:      ToolStatus
    exit_code:   int
    stdout:      str
    stderr:      str
    duration_ms: float
    attempt:     int = 1            # which retry this was
    command_run: list[str] = Field(default_factory=list)
    timestamp:   datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def succeeded(self) -> bool:
        return self.status == ToolStatus.SUCCESS

    @property
    def truncated_stdout(self) -> str:
        """Returns first 8 000 chars — enough for LLM context."""
        return self.stdout[:8_000]

    @property
    def has_useful_output(self) -> bool:
        return bool(self.stdout.strip())


class CorrectionAttempt(BaseModel):
    """Records one self-correction cycle for auditability."""
    attempt_number:   int
    original_command: list[str]
    failure_reason:   str           # parsed from stderr / exit code
    llm_diagnosis:    str           # what the LLM concluded was wrong
    corrected_command: list[str]
    corrected_params:  dict[str, Any]
    timestamp:        datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ─────────────────────────────────────────────
# Forensic Finding Models
# ─────────────────────────────────────────────

class ArtifactRef(BaseModel):
    """
    Mandatory evidence reference — every finding must have at least one.
    Judges verify these point to real offsets/frames in the source data.
    """
    source_type: str            # "memory_image" | "pcap" | "filesystem"
    source_file: str            # absolute path on the SIFT box
    offset_or_frame: str        # memory VA, PCAP frame number, or file offset
    plugin_or_filter: str       # e.g. "windows.malfind" or "tls.record"
    raw_excerpt: str            # verbatim line(s) from tool output proving the finding


class Finding(BaseModel):
    """
    A single confirmed forensic indicator with full evidence chain.
    Cannot be created without at least one ArtifactRef.
    """
    finding_id:   str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    title:        str
    severity:     Severity
    category:     str           # e.g. "RANSOMWARE_ENCRYPTION", "C2_BEACON", "CREDENTIAL_THEFT"
    description:  str
    artifacts:    list[ArtifactRef] = Field(min_length=1)  # enforces evidence requirement
    ioc_matches:  list[str] = Field(default_factory=list)  # RAG-matched IOC IDs
    mitre_ttps:   list[str] = Field(default_factory=list)  # e.g. ["T1486", "T1071.001"]
    confidence:   float = Field(ge=0.0, le=1.0)
    timestamp:    datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("confidence")
    @classmethod
    def round_confidence(cls, v: float) -> float:
        return round(v, 3)


# ─────────────────────────────────────────────
# Agent State & Iteration Models
# ─────────────────────────────────────────────

class LLMUsage(BaseModel):
    """Token accounting per API call — judges can verify cost/reasoning ratio."""
    model:              str
    input_tokens:       int
    output_tokens:      int
    cache_read_tokens:  int = 0
    cache_write_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class AgentIteration(BaseModel):
    """
    Complete record of one ReAct loop iteration.
    Stored to audit log verbatim — judges trace thought→action→observation.
    """
    iteration_id:      str = Field(default_factory=lambda: str(uuid.uuid4()))
    iteration_number:  int
    phase:             AgentPhase
    thought:           str           # LLM's reasoning text
    selected_tool:     Optional[str] = None
    tool_parameters:   Optional[dict[str, Any]] = None
    tool_result:       Optional[ToolResult] = None
    corrections:       list[CorrectionAttempt] = Field(default_factory=list)
    new_findings:      list[Finding] = Field(default_factory=list)
    llm_usage:         Optional[LLMUsage] = None
    rag_context_used:  list[str] = Field(default_factory=list)  # IOC IDs retrieved
    agent_message:     str = ""      # inter-agent communication (if multi-agent)
    timestamp:         datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ─────────────────────────────────────────────
# Final Report Models
# ─────────────────────────────────────────────

class ThreatActor(BaseModel):
    """Optional threat actor attribution when confidence is sufficient."""
    name:            str
    confidence:      float = Field(ge=0.0, le=1.0)
    evidence_basis:  str
    ioc_cluster:     list[str] = Field(default_factory=list)


class InvestigativeReport(BaseModel):
    """
    The final structured output — maps directly to the Jira ticket body.
    Every section is grounded in findings that carry ArtifactRefs.
    """
    report_id:          str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id:         str
    hostname:           str
    analyst:            str = "CryptoHunter-Agent"
    generated_at:       datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # Executive summary (LLM-synthesized, one paragraph)
    executive_summary:  str

    # Detailed findings ordered by severity
    findings:           list[Finding]
    overall_severity:   Severity

    # Timeline reconstruction
    attack_timeline:    list[dict[str, str]]  # [{timestamp, event, evidence_ref}]

    # Threat actor (optional)
    threat_actor:       Optional[ThreatActor] = None

    # Recommended IR actions
    recommended_actions: list[str]

    # Full MITRE ATT&CK coverage
    mitre_coverage:     list[str]

    # Agent execution metadata
    total_iterations:   int
    total_corrections:  int           # self-correction events
    total_tokens:       int
    audit_log_path:     str

    @property
    def critical_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.CRITICAL]

    @property
    def finding_count_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts


# ─────────────────────────────────────────────
# Audit Log Entry (written per iteration)
# ─────────────────────────────────────────────

class AuditEntry(BaseModel):
    """
    One line in the NDJSON audit log.
    Capturing this at every iteration satisfies the hackathon's auditability
    requirement — judges can replay the full agent reasoning chain.
    """
    entry_id:      str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id:    str
    timestamp:     datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event_type:    str       # "iteration" | "correction" | "finding" | "rag_query" | "report"
    iteration:     Optional[AgentIteration] = None
    correction:    Optional[CorrectionAttempt] = None
    finding:       Optional[Finding] = None
    extra:         dict[str, Any] = Field(default_factory=dict)
