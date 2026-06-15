"""
Central configuration for CryptoHunter.
All tunable parameters live here; environment variables override defaults.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# ── Project layout ─────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).parent.parent
LOG_DIR = PROJECT_ROOT / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

# ── LLM ────────────────────────────────────────────────────────────────────────
ANTHROPIC_API_KEY: str = os.environ["ANTHROPIC_API_KEY"]
LLM_MODEL: str = os.getenv("LLM_MODEL", "claude-sonnet-4-6")
LLM_MAX_TOKENS: int = int(os.getenv("LLM_MAX_TOKENS", "8192"))

# ── Agent loop ─────────────────────────────────────────────────────────────────
MAX_AGENT_ITERATIONS: int = int(os.getenv("MAX_AGENT_ITERATIONS", "25"))
# How many times the self-correction engine will retry a failed tool call
MAX_TOOL_RETRIES: int = int(os.getenv("MAX_TOOL_RETRIES", "3"))

# ── Forensic tool paths (SIFT Workstation defaults) ────────────────────────────
VOLATILITY3_PATH: str = os.getenv("VOLATILITY3_PATH", "/opt/volatility3/vol.py")
TSHARK_PATH: str = os.getenv("TSHARK_PATH", "/usr/bin/tshark")
PYTHON_PATH: str = os.getenv("PYTHON_PATH", "/usr/bin/python3")
TOOL_TIMEOUT_SECONDS: int = int(os.getenv("TOOL_TIMEOUT_SECONDS", "300"))

# ── Qdrant / RAG ───────────────────────────────────────────────────────────────
QDRANT_HOST: str = os.getenv("QDRANT_HOST", "localhost")
QDRANT_PORT: int = int(os.getenv("QDRANT_PORT", "6333"))
QDRANT_COLLECTION: str = os.getenv("QDRANT_COLLECTION", "ransomware_iocs")
EMBEDDING_MODEL: str = os.getenv(
    "EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2"
)

# ── Jira ───────────────────────────────────────────────────────────────────────
JIRA_BASE_URL: str = os.getenv("JIRA_BASE_URL", "")
JIRA_EMAIL: str = os.getenv("JIRA_EMAIL", "")
JIRA_API_TOKEN: str = os.getenv("JIRA_API_TOKEN", "")
JIRA_PROJECT_KEY: str = os.getenv("JIRA_PROJECT_KEY", "SOC")
JIRA_ISSUE_TYPE: str = os.getenv("JIRA_ISSUE_TYPE", "Incident")
