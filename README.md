# CryptoHunter

**Autonomous Ransomware & Cryptographic Anomaly Detection Agent**
SANS SIFT Hackathon — FIND EVIL! AI HACKATHON

---

## What It Does

CryptoHunter is an autonomous DFIR agent that:

1. Analyses **memory images** using Volatility 3 to detect ransomware processes, injected code, shadow copy deletion, and cryptographic DLL abuse
2. Analyses **network captures** using TShark to detect C2 beaconing, encrypted tunnels, DNS beaconing, data exfiltration, and cryptocurrency mining
3. **Self-corrects** when tools fail — autonomously retries with adjusted parameters without any human input
4. Enriches findings against a **RAG-backed IOC store** (Qdrant) with historical threat intelligence
5. Synthesizes everything into a **structured investigative narrative** with a full MITRE ATT&CK mapping
6. Creates a **Jira High-Priority ticket** with the complete report and audit log attached

---

## Project Structure

```
C:\dev\cryptohunter\
│
├── main.py                     ← Entry point (run this)
├── requirements.txt
├── .env.example                ← Copy to .env and fill in your keys
│
├── models/
│   └── schemas.py              ← All Pydantic data models (Finding, ArtifactRef, AuditEntry, etc.)
│
├── config/
│   └── settings.py             ← Environment-variable driven config
│
├── audit/
│   └── logger.py               ← NDJSON structured audit logger
│
├── tools/
│   ├── base.py                 ← Abstract ForensicTool base class (safe subprocess)
│   ├── volatility.py           ← Volatility 3 wrapper (9 plugins)
│   ├── tshark.py               ← TShark wrapper (6 analysis modes)
│   └── registry.py             ← Anthropic tool_use schema definitions
│
├── rag/
│   └── client.py               ← Qdrant vector store client + 14 seed IOCs + fallback
│
├── agent/
│   ├── prompts.py              ← System prompt, correction prompts, investigation brief
│   ├── loop.py                 ← Core ReAct loop + SelfCorrectionEngine
│   └── synthesizer.py          ← NarrativeSynthesizer → InvestigativeReport
│
├── integrations/
│   └── jira.py                 ← Jira REST API v3 + Atlassian Document Format body
│
└── tests/
    └── test_tools.py           ← Unit tests (no real binaries needed)
```

---

## Requirements

- Python 3.10+
- SANS SIFT Workstation (for Volatility 3 and TShark)
- An Anthropic API key
- Qdrant (optional — built-in in-memory fallback available)
- Jira account (optional — ticket creation is skippable)

---

## Installation

```bash
cd C:\dev\cryptohunter

# Install all dependencies
pip install -r requirements.txt
```

**On SIFT Linux:**
```bash
cp -r /mnt/c/dev/cryptohunter ~/cryptohunter
cd ~/cryptohunter
pip install -r requirements.txt
```

---

## Configuration

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

| Variable | Required | Default | Description |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | **Yes** | — | Your Anthropic API key |
| `VOL_BINARY` | No | `vol` | Path to Volatility 3 binary |
| `TSHARK_BINARY` | No | `tshark` | Path to TShark binary |
| `QDRANT_URL` | No | `http://localhost:6333` | Qdrant server URL |
| `QDRANT_FALLBACK` | No | `false` | Set `true` to skip Qdrant and use built-in in-memory IOC list |
| `AUDIT_DIR` | No | `/var/log/cryptohunter` | Where to write audit logs and reports |
| `CRYPTOHUNTER_MODEL` | No | `claude-opus-4-7` | Claude model to use |
| `JIRA_BASE_URL` | No | — | e.g. `https://yourorg.atlassian.net` |
| `JIRA_EMAIL` | No | — | Your Jira account email |
| `JIRA_API_TOKEN` | No | — | Jira API token (not your password) |
| `JIRA_PROJECT_KEY` | No | `SOC` | Jira project to create tickets in |
| `JIRA_ISSUE_TYPE` | No | `Incident` | Jira issue type |
| `JIRA_ASSIGNEE_ID` | No | — | Jira account ID of the assignee |

---

## Usage

### Full Investigation (Memory + Network)

```bash
export ANTHROPIC_API_KEY=sk-ant-...
export QDRANT_FALLBACK=true

python main.py \
  --image /cases/memdump.raw \
  --pcap  /cases/capture.pcapng \
  --host  VICTIM-WIN10
```

### Memory Image Only

```bash
python main.py --image /cases/memdump.raw --host VICTIM-PC
```

### Network Capture Only

```bash
python main.py --pcap /cases/capture.pcap --host VICTIM-PC
```

### Skip Jira Ticket Creation

```bash
python main.py --image /cases/memdump.raw --host VICTIM-PC --no-jira
```

### Replay an Audit Log (Post-Analysis Review)

```bash
python main.py --replay /var/log/cryptohunter/session_20260527T....ndjson
```

### Seed the RAG Store and Exit

```bash
python main.py --seed-rag
```

### Full CLI Help

```bash
python main.py --help
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Investigation complete — no HIGH/CRITICAL findings |
| `1` | HIGH or CRITICAL findings detected — take immediate action |
| `2` | Agent execution error (check stderr) |

Exit code `1` makes CryptoHunter shell-pipeline friendly:
```bash
python main.py --image mem.raw --host PC && echo "Clean" || echo "ALERT: threat detected"
```

---

## Output Files

Both are written to `AUDIT_DIR` (default `/var/log/cryptohunter/`):

### 1. JSON Report (`report_<id>.json`)

Structured `InvestigativeReport` containing:
- Executive summary
- All confirmed findings (each with artifact references)
- Attack timeline
- MITRE ATT&CK coverage
- Recommended IR actions
- Agent metadata (iterations, self-corrections, token usage)

### 2. NDJSON Audit Log (`session_<timestamp>_<id>.ndjson`)

One JSON object per line. Every event is recorded:

| `event_type` | What it captures |
|---|---|
| `session_start` | Session ID, log path |
| `iteration` | Full ReAct iteration: thought, tool selected, params, result, findings |
| `self_correction` | Original command, failure reason, LLM diagnosis, corrected command |
| `finding_confirmed` | Complete finding with all artifact references |
| `rag_query` | Query text, results returned, similarity scores |
| `llm_request` / `llm_response` | Full message history, model, token usage |
| `report_generated` | Final report metadata |
| `session_end` | Completion timestamp |

**Replay any session:**
```bash
python main.py --replay /var/log/cryptohunter/session_*.ndjson
```

---

## What the Agent Detects

### Memory Analysis (Volatility 3)

| Plugin | What CryptoHunter looks for |
|---|---|
| `windows.malfind` | Injected PE (MZ header) in RWX memory regions — ransomware DLL staging |
| `windows.netscan` | Active connections on non-standard ports from unexpected processes |
| `windows.cmdline` | `vssadmin delete shadows`, `bcdedit /set recoveryenabled no`, `cipher /w`, event log clearing |
| `windows.dlllist` | Cryptographic DLLs (`bcrypt.dll`, `libsodium.dll`, etc.) loaded in unexpected processes |
| `windows.filescan` | Files with ransomware extensions (`.wncry`, `.locked`, `.encrypted`, `.ryuk`, etc.) |
| `windows.pslist` | Suspicious process names from threat intel (e.g. `tasksche.exe`, `mssecsvc.exe`) |
| `windows.pstree` | Unusual parent-child relationships |
| `windows.handles` | Mass file open patterns (encryption in progress) |
| `windows.registry.printkey` | Ransomware persistence registry keys |

### Network Analysis (TShark)

| Mode | What CryptoHunter looks for |
|---|---|
| `tls_anomaly` | TLS traffic on non-standard ports (non-443/993/995) |
| `ja3` | Known-malicious JA3 fingerprints (Cobalt Strike, Meterpreter, Emotet) |
| `dns_beacon` | High-frequency DNS queries to the same domain (≥30 queries = beacon threshold) |
| `data_exfil` | Large outbound transfers (≥1 MB) to public IP addresses |
| `mining` | Stratum mining protocol, connections to known mining pool ports (3333, 4444, 14444, etc.) |
| `high_freq` | Rapid SYN connections from a single source (C2 reconnect loop) |

### RAG-Enriched IOCs (Built-in)

14 seed indicators loaded on startup:

- WannaCry process names (`tasksche.exe`, `mssecsvc.exe`, `wanakiwi.exe`)
- Ransomware file extensions (`.wncry`, `.locked`, `.ryuk`)
- Cobalt Strike and Metasploit JA3 hashes
- Shadow copy deletion command strings
- Recovery-disabling command strings
- Cryptocurrency mining protocol patterns
- Suspicious cryptographic DLL names

---

## How Self-Correction Works

When a forensic tool fails, the agent does **not** stop or ask for help. Instead:

```
Tool fails
    │
    ▼
classify_error() → typed error code
    │              (profile_mismatch / empty_output / timeout /
    │               invalid_display_filter / pcap_not_found / ...)
    ▼
LLM receives:
  - exact stderr output
  - original parameters
  - error code + correction hint
  - structured tool: submit_corrected_params()
    │
    ▼
LLM returns diagnosis + corrected parameters
    │
    ▼
Tool retries with corrected parameters
    │
    ▼
Up to 3 attempts total, then marked EXHAUSTED
and the agent moves to the next investigation step
```

Every correction attempt is written to the audit log as a `self_correction` event with the original command, failure reason, LLM diagnosis, and corrected command — fully traceable.

---

## How Traceable Accuracy Works

Every `Finding` object is **enforced by the data model** to have at least one `ArtifactRef`:

```python
class Finding(BaseModel):
    artifacts: list[ArtifactRef] = Field(min_length=1)  # cannot be empty
```

Each `ArtifactRef` contains:
- `source_file` — absolute path to the evidence file
- `offset_or_frame` — memory VA, PCAP frame number, or file offset
- `plugin_or_filter` — the exact Volatility plugin or TShark filter used
- `raw_excerpt` — verbatim lines from tool output proving the finding

If a tool returns anomaly output without an `artifact_key`, no `Finding` is created. Hallucinations are structurally impossible.

---

## Running Tests

Tests run without any real Volatility or TShark binaries (subprocess is mocked):

```bash
cd C:\dev\cryptohunter
pytest tests/test_tools.py -v
```

**Test coverage:**
- Volatility command builder (basic, with PID, no shell injection)
- Volatility output parsers (malfind MZ detection, filescan ransom extension, cmdline shadow copy)
- Volatility error classifier (profile mismatch, empty output, timeout)
- TShark command builder (analysis modes, packet limit)
- TShark anomaly detectors (DNS beacon, JA3 fingerprint)
- TShark error classifier (invalid filter, file not found)
- Finding model enforcement (rejects empty artifact list)

---

## Jira Ticket Structure

When Jira is configured, the ticket is created with:

- **Summary:** `[CRITICAL] CryptoHunter: Ransomware/Crypto Anomaly on VICTIM-PC — 5 finding(s) — 2026-05-27 14:32 UTC`
- **Priority:** Highest (for CRITICAL), High, Medium, Low based on overall severity
- **Labels:** `cryptohunter`, `ransomware`, `automated-detection`
- **Description:** Full Atlassian Document Format body with:
  - Investigation metadata table
  - Executive summary
  - Finding severity breakdown
  - Each finding with evidence artifacts in code blocks
  - Attack timeline table
  - Threat actor attribution (if identified)
  - Recommended IR actions checklist
- **Attachments:**
  - Full NDJSON audit log
  - JSON report file

---

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────┐
│                      main.py                            │
│  argparse → init components → run agent → report        │
└─────────────────┬───────────────────────────────────────┘
                  │
                  ▼
┌─────────────────────────────────────────────────────────┐
│              CryptoHunterAgent  (agent/loop.py)         │
│                                                         │
│  ┌──────────────────────────────────────────────────┐   │
│  │              ReAct Loop (max 25 iterations)      │   │
│  │                                                  │   │
│  │  LLM (Claude) ──tool_use──► ForensicTool         │   │
│  │       ▲                          │               │   │
│  │       │                          ▼               │   │
│  │       │               SelfCorrectionEngine       │   │
│  │       │               (up to 3 retries each)     │   │
│  │       │                          │               │   │
│  │       └──── observation ◄────────┘               │   │
│  │                                                  │   │
│  │  Finding created only if artifact_key present    │   │
│  │  Every iteration → AuditLogger.log_iteration()   │   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────┬───────────────────────────────────────┘
                  │
        ┌─────────┼──────────┐
        ▼         ▼          ▼
  Volatility3  TShark    RAGClient
   (tools/)   (tools/)   (rag/)
                              │
                          Qdrant /
                         in-memory
                              │
                         SEED_IOCS
                        (14 built-in)
                  │
                  ▼
┌─────────────────────────────────────────────────────────┐
│         NarrativeSynthesizer  (agent/synthesizer.py)    │
│  Findings → LLM → InvestigativeReport (structured)      │
└─────────────────┬───────────────────────────────────────┘
                  │
        ┌─────────┴──────────┐
        ▼                    ▼
   JSON report          Jira ticket
  (audit dir)         (integrations/)
```

---

## MITRE ATT&CK Coverage

| Technique | ID | Detected By |
|---|---|---|
| Data Encrypted for Impact | T1486 | malfind, filescan, dlllist |
| Inhibit System Recovery | T1490 | cmdline (vssadmin, bcdedit) |
| Process Injection | T1055 | malfind (MZ header + RWX) |
| Application Layer Protocol: Web Protocols | T1071.001 | tshark ja3, tls_anomaly |
| Application Layer Protocol: DNS | T1071.004 | tshark dns_beacon |
| Exfiltration Over C2 Channel | T1048 | tshark data_exfil |
| Resource Hijacking (cryptomining) | T1496 | tshark mining |
| Disk Wipe | T1561.001 | cmdline (cipher /w) |
| Masquerading | T1036 | pslist (known-bad process names) |

---

## Troubleshooting

**`ANTHROPIC_API_KEY` not set:**
```
ERROR: Missing required environment variable: 'ANTHROPIC_API_KEY'
```
→ `export ANTHROPIC_API_KEY=sk-ant-...`

**Volatility not found:**
```
BINARY NOT FOUND: 'vol'. Is it on PATH?
```
→ `export VOL_BINARY=/opt/volatility3/vol.py` or `which vol3`

**TShark permission error on SIFT:**
```bash
sudo chmod +x /usr/bin/tshark
# or add yourself to the wireshark group:
sudo usermod -aG wireshark $USER
```

**Qdrant not running:**
```bash
export QDRANT_FALLBACK=true   # use built-in IOC list instead
# or start Qdrant:
docker run -p 6333:6333 qdrant/qdrant
```

**Audit dir not writable:**
```bash
export AUDIT_DIR=/tmp/cryptohunter
```

**Profile mismatch on memory image:**
The self-correction engine handles this automatically. If it fails after 3 retries, Volatility 3 auto-detection will be used without any profile flag.
