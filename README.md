# CryptoHunter — Autonomous DFIR Agent

**CryptoHunter** is an autonomous Digital Forensics and Incident Response (DFIR) agent built for the SANS FIND EVIL! AI Hackathon. It is designed to hunt ransomware and cryptographic anomalies across memory and network captures.

## 🚀 Elevator Pitch

CryptoHunter: Autonomous DFIR agent. Hunts ransomware & crypto anomalies in memory/network. Self-correcting engine transforms raw evidence into audit-ready, artifact-cited investigative narratives.

## 🧠 Inspiration

In the "Find Evil" challenge, speed and accuracy are everything. We built CryptoHunter to bridge the gap between complex forensic toolsets and actionable intelligence, creating an agent that understands the "why" and self-heals when tools encounter environmental hurdles.

## 🛠️ Built With

- **LLM:** Anthropic Claude 3.5 Sonnet & Opus
- **Forensics:** Volatility 3, TShark (Wireshark)
- **Database:** Qdrant (Vector Store for Ransomware TTPs)
- **Frameworks:** Python, Pydantic, Anthropic Tool Use API
- **Integrations:** Jira Cloud API

## ✨ Key Features

- **Autonomous Self-Correction:** Diagnoses CLI errors (timeouts, profile mismatches) and retries with corrected parameters.
- **Traceable Accuracy:** Strictly enforces artifact citations (memory offsets, frame numbers) for every finding to eliminate hallucinations.
- **Structured Analysis:** Follows expert DFIR phases: process enumeration -> memory anomalies -> network state -> command lines -> RAG enrichment.
- **Auditability:** Generates an immutable NDJSON audit trail of every thought and tool call for forensic integrity.

## 📖 Challenges & Learnings

We overcame significant hurdles in parsing non-standard forensic tool outputs. We learned that "Agentic DFIR" requires transparency; our audit log isn't just a feature, it's a requirement for forensic validity.

## ⚙️ Setup

1. Ensure you are on a SANS SIFT Workstation or have Volatility 3 and TShark installed.
2. Set your environment variables:
   ```bash
   export ANTHROPIC_API_KEY='your-key'
   export JIRA_API_TOKEN='your-token'
   ```
3. Run an investigation:
   ```bash
   python main.py --image /path/to/memdump.raw --pcap /path/to/capture.pcap
   ```

---

_Submitted for the SANS FIND EVIL! AI Hackathon._
