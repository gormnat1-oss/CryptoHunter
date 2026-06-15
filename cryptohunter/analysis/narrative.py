"""
Final narrative synthesis utilities.

Takes all accumulated findings from the agentic loop and produces a
structured, auditable investigation report suitable for Jira and archival.
"""
from datetime import datetime, timezone
from typing import Any, Dict, List

# Severity ordering for sorting findings (lower index = more severe)
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Human-readable names for common MITRE ATT&CK technique IDs
MITRE_NAMES: Dict[str, str] = {
    "T1055":     "Process Injection",
    "T1055.001": "Dynamic-link Library Injection",
    "T1486":     "Data Encrypted for Impact (Ransomware)",
    "T1490":     "Inhibit System Recovery",
    "T1071.001": "Application Layer Protocol — Web",
    "T1573":     "Encrypted Channel",
    "T1573.002": "Asymmetric Cryptography C2",
    "T1036.005": "Masquerading — Match Legitimate Name",
    "T1059":     "Command and Scripting Interpreter",
    "T1059.003": "Windows Command Shell",
    "T1003":     "OS Credential Dumping",
    "T1003.001": "LSASS Memory",
    "T1070.004": "File Deletion",
    "T1562.001": "Impair Defenses — Disable Security Tools",
    "T1048.002": "Exfiltration Over Asymmetric Encrypted Non-C2 Protocol",
    "T1568.002": "Domain Generation Algorithms",
}


def build_narrative(
    session_id: str,
    findings: List[Dict],
    executive_summary: str,
    incident_classification: str,
    confidence_level: str,
    recommended_actions: List[str],
    audit_log_path: str,
    token_stats: Dict[str, int],
) -> Dict[str, Any]:
    """
    Assemble the structured investigation narrative from agent findings.

    The output dict is the canonical deliverable: it feeds the Jira formatter,
    gets written to disk as JSON, and is the primary artefact judges review.
    """
    # Sort by severity so the most critical findings appear first
    sorted_findings = sorted(
        findings,
        key=lambda f: _SEVERITY_RANK.get(f.get("severity", "LOW"), 99),
    )

    # Aggregate MITRE coverage across all findings
    mitre_coverage: Dict[str, str] = {}
    for f in findings:
        for tid in f.get("mitre_attack", []):
            mitre_coverage[tid] = MITRE_NAMES.get(tid, "Unknown Technique")

    # Flatten all artifact citations into a single evidence chain
    evidence_chain: List[Dict] = []
    for f in findings:
        for art in f.get("artifacts", []):
            evidence_chain.append(
                {
                    **art,
                    "finding_id": f.get("finding_id", "N/A"),
                    "finding_title": f.get("title", "N/A"),
                    "finding_severity": f.get("severity", "N/A"),
                }
            )

    # Severity histogram
    sev_counts = {k: 0 for k in _SEVERITY_RANK}
    for f in findings:
        sev = f.get("severity", "LOW")
        if sev in sev_counts:
            sev_counts[sev] += 1

    return {
        "schema_version": "1.0",
        "session_id": session_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "incident_classification": incident_classification,
        "confidence_level": confidence_level,
        "executive_summary": executive_summary,
        "severity_summary": sev_counts,
        "total_findings": len(findings),
        "findings": sorted_findings,
        "mitre_attack_coverage": [
            {"technique_id": tid, "technique_name": name}
            for tid, name in sorted(mitre_coverage.items())
        ],
        "evidence_chain": evidence_chain,
        "recommended_actions": recommended_actions,
        "audit_log_path": audit_log_path,
        "token_stats": token_stats,
    }
