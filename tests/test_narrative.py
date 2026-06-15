"""Tests for cryptohunter/analysis/narrative.py — pure unit tests, no I/O."""
import pytest

from cryptohunter.analysis.narrative import MITRE_NAMES, build_narrative


def _build(findings=None, classification="Ransomware Confirmed", confidence="HIGH"):
    return build_narrative(
        session_id="test-sess",
        findings=findings or [],
        executive_summary="Test summary.",
        incident_classification=classification,
        confidence_level=confidence,
        recommended_actions=["Isolate host", "Reset credentials"],
        audit_log_path="/tmp/audit.jsonl",
        token_stats={"total_input_tokens": 1000, "total_output_tokens": 500, "total_tokens": 1500},
    )


class TestBuildNarrativeStructure:
    def test_required_top_level_keys_present(self):
        n = _build()
        for key in ("schema_version", "session_id", "generated_at_utc",
                    "incident_classification", "confidence_level",
                    "executive_summary", "severity_summary", "total_findings",
                    "findings", "mitre_attack_coverage", "evidence_chain",
                    "recommended_actions", "audit_log_path", "token_stats"):
            assert key in n, f"Missing key: {key}"

    def test_schema_version_is_1_0(self):
        assert _build()["schema_version"] == "1.0"

    def test_session_id_preserved(self):
        assert _build()["session_id"] == "test-sess"

    def test_empty_findings_gives_zero_count(self):
        n = _build(findings=[])
        assert n["total_findings"] == 0
        assert n["findings"] == []
        assert n["evidence_chain"] == []


class TestFindingsSorting:
    def test_critical_before_high_before_medium(self, sample_findings):
        # Add a MEDIUM finding
        sample_findings.append({
            "finding_id": "eeff5566",
            "title": "Low-severity event",
            "severity": "MEDIUM",
            "artifacts": [],
            "mitre_attack": [],
        })
        n = _build(findings=sample_findings)
        severities = [f["severity"] for f in n["findings"]]
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        assert severities == sorted(severities, key=lambda s: order.get(s, 99))

    def test_unknown_severity_sorted_last(self):
        findings = [
            {"finding_id": "a", "title": "A", "severity": "LOW", "artifacts": [], "mitre_attack": []},
            {"finding_id": "b", "title": "B", "severity": "UNKNOWN", "artifacts": [], "mitre_attack": []},
            {"finding_id": "c", "title": "C", "severity": "HIGH", "artifacts": [], "mitre_attack": []},
        ]
        n = _build(findings=findings)
        assert n["findings"][0]["severity"] == "HIGH"
        assert n["findings"][1]["severity"] == "LOW"


class TestSeveritySummary:
    def test_histogram_counts_correctly(self, sample_findings):
        n = _build(findings=sample_findings)
        assert n["severity_summary"]["CRITICAL"] == 1
        assert n["severity_summary"]["HIGH"] == 1
        assert n["severity_summary"]["MEDIUM"] == 0
        assert n["severity_summary"]["LOW"] == 0

    def test_all_severity_keys_present_even_when_zero(self):
        n = _build(findings=[])
        assert set(n["severity_summary"].keys()) == {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


class TestMitreAttackCoverage:
    def test_deduplicates_techniques(self, sample_findings):
        # Both findings don't share techniques, but let's add a dupe
        sample_findings[0]["mitre_attack"].append("T1490")  # now shared with finding[1]
        n = _build(findings=sample_findings)
        ids = [e["technique_id"] for e in n["mitre_attack_coverage"]]
        assert len(ids) == len(set(ids)), "Duplicate MITRE IDs in coverage"

    def test_known_technique_has_human_name(self, sample_findings):
        n = _build(findings=sample_findings)
        coverage = {e["technique_id"]: e["technique_name"] for e in n["mitre_attack_coverage"]}
        assert coverage.get("T1055") == MITRE_NAMES["T1055"]
        assert coverage.get("T1490") == MITRE_NAMES["T1490"]

    def test_unknown_technique_id_labeled_unknown(self):
        findings = [{
            "finding_id": "x",
            "title": "X",
            "severity": "LOW",
            "artifacts": [],
            "mitre_attack": ["T9999"],
        }]
        n = _build(findings=findings)
        names = [e["technique_name"] for e in n["mitre_attack_coverage"]]
        assert "Unknown Technique" in names

    def test_sorted_by_technique_id(self, sample_findings):
        n = _build(findings=sample_findings)
        ids = [e["technique_id"] for e in n["mitre_attack_coverage"]]
        assert ids == sorted(ids)


class TestEvidenceChain:
    def test_artifacts_flattened_from_all_findings(self, sample_findings):
        n = _build(findings=sample_findings)
        # sample_findings has 1 artifact each → 2 total in chain
        assert len(n["evidence_chain"]) == 2

    def test_evidence_chain_entry_has_finding_id(self, sample_findings):
        n = _build(findings=sample_findings)
        for entry in n["evidence_chain"]:
            assert "finding_id" in entry
            assert "finding_title" in entry
            assert "finding_severity" in entry

    def test_finding_without_artifacts_not_in_chain(self):
        findings = [{"finding_id": "x", "title": "X", "severity": "LOW", "artifacts": [], "mitre_attack": []}]
        n = _build(findings=findings)
        assert n["evidence_chain"] == []


class TestRecommendedActions:
    def test_actions_preserved(self):
        n = _build()
        assert "Isolate host" in n["recommended_actions"]
        assert "Reset credentials" in n["recommended_actions"]
