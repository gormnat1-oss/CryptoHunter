"""
CryptoHunter Configuration

All settings loaded from environment variables with sane defaults.
Never hard-code secrets — use a .env file or shell exports on the SIFT box.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Settings:
    # Anthropic
    anthropic_api_key: str = field(default_factory=lambda: os.environ["ANTHROPIC_API_KEY"])
    llm_model:         str = field(default_factory=lambda: os.getenv("CRYPTOHUNTER_MODEL", "claude-opus-4-7"))

    # Forensic tool binaries (override if not on PATH)
    vol_binary:        str = field(default_factory=lambda: os.getenv("VOL_BINARY", "vol"))
    tshark_binary:     str = field(default_factory=lambda: os.getenv("TSHARK_BINARY", "tshark"))

    # Qdrant
    qdrant_url:        str  = field(default_factory=lambda: os.getenv("QDRANT_URL", "http://localhost:6333"))
    qdrant_fallback:   bool = field(default_factory=lambda: os.getenv("QDRANT_FALLBACK", "false").lower() == "true")

    # Audit
    audit_output_dir:  str = field(default_factory=lambda: os.getenv("AUDIT_DIR", "/var/log/cryptohunter"))

    # Jira (all optional — skip ticket creation if not configured)
    jira_base_url:     Optional[str] = field(default_factory=lambda: os.getenv("JIRA_BASE_URL"))
    jira_email:        Optional[str] = field(default_factory=lambda: os.getenv("JIRA_EMAIL"))
    jira_api_token:    Optional[str] = field(default_factory=lambda: os.getenv("JIRA_API_TOKEN"))
    jira_project_key:  str           = field(default_factory=lambda: os.getenv("JIRA_PROJECT_KEY", "SOC"))
    jira_issue_type:   str           = field(default_factory=lambda: os.getenv("JIRA_ISSUE_TYPE", "Incident"))
    jira_assignee_id:  Optional[str] = field(default_factory=lambda: os.getenv("JIRA_ASSIGNEE_ID"))

    @property
    def jira_configured(self) -> bool:
        return all([self.jira_base_url, self.jira_email, self.jira_api_token])
