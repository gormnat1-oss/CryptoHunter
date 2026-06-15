"""
Tests for cryptohunter/rag/qdrant_store.py.

All tests use the keyword-fallback path (no Qdrant or sentence-transformers
required), so they run on any machine.
"""
import pytest

from cryptohunter.rag.qdrant_store import SEED_IOCS, ThreatIntelStore


@pytest.fixture
def store(monkeypatch):
    """ThreatIntelStore forced into keyword-fallback mode."""
    monkeypatch.setattr("cryptohunter.rag.qdrant_store._QDRANT_OK", False)
    monkeypatch.setattr("cryptohunter.rag.qdrant_store._ST_OK", False)
    return ThreatIntelStore()


class TestKeywordFallbackQuery:
    def test_returns_list(self, store):
        result = store.query("vssadmin shadow copy deletion")
        assert isinstance(result, list)

    def test_vssadmin_query_finds_r001(self, store):
        result = store.query("vssadmin delete shadows")
        ioc_ids = [r["ioc_id"] for r in result]
        assert "R001" in ioc_ids

    def test_bcdedit_query_finds_r007(self, store):
        result = store.query("bcdedit recoveryenabled")
        ioc_ids = [r["ioc_id"] for r in result]
        assert "R007" in ioc_ids

    def test_lsass_query_finds_r009(self, store):
        result = store.query("lsass credential dump unusual dll")
        ioc_ids = [r["ioc_id"] for r in result]
        assert "R009" in ioc_ids

    def test_injection_query_finds_rwx(self, store):
        result = store.query("PAGE_EXECUTE_READWRITE no backing file injection")
        ioc_ids = [r["ioc_id"] for r in result]
        assert "R003" in ioc_ids

    def test_top_k_limits_results(self, store):
        result = store.query("ransomware encryption shadow backup delete", top_k=2)
        assert len(result) <= 2

    def test_top_k_default_is_five(self, store):
        result = store.query("ransomware")
        assert len(result) <= 5

    def test_results_sorted_by_score_descending(self, store):
        result = store.query("shadow copy deletion vssadmin ransomware", top_k=10)
        scores = [r["similarity_score"] for r in result]
        assert scores == sorted(scores, reverse=True)

    def test_similarity_score_present_in_each_result(self, store):
        result = store.query("shadow copy deletion")
        for r in result:
            assert "similarity_score" in r
            assert 0.0 <= r["similarity_score"] <= 1.0

    def test_no_match_returns_empty_list(self, store):
        result = store.query("xyzzy quantum entanglement irrelevant")
        assert result == []

    def test_empty_query_returns_empty_list(self, store):
        result = store.query("")
        assert result == []

    def test_result_contains_required_ioc_fields(self, store):
        result = store.query("vssadmin shadow")
        assert len(result) > 0
        for r in result:
            for field in ("ioc_id", "ioc_type", "value", "threat_family",
                          "description", "severity", "mitre_techniques"):
                assert field in r, f"Missing field: {field}"


class TestAddIoc:
    def test_add_ioc_makes_it_queryable(self, store):
        store.add_ioc({
            "ioc_id": "TEST001",
            "ioc_type": "behavior",
            "value": "uniquemalwarebehavior XYZ",
            "threat_family": "TestFamily",
            "description": "A test IOC for unit testing uniquemalwarebehavior.",
            "severity": "HIGH",
            "mitre_techniques": ["T1059"],
            "references": [],
        })
        result = store.query("uniquemalwarebehavior XYZ TestFamily")
        ioc_ids = [r["ioc_id"] for r in result]
        assert "TEST001" in ioc_ids

    def test_add_multiple_iocs(self, store):
        for i in range(3):
            store.add_ioc({
                "ioc_id": f"BULK{i:03d}",
                "ioc_type": "behavior",
                "value": f"bulktestbehavior{i}",
                "threat_family": "BulkFamily",
                "description": f"Bulk test IOC number {i} bulktestbehavior.",
                "severity": "MEDIUM",
                "mitre_techniques": [],
                "references": [],
            })
        result = store.query("bulktestbehavior BulkFamily")
        found = [r["ioc_id"] for r in result if r["ioc_id"].startswith("BULK")]
        assert len(found) >= 1


class TestSeedData:
    def test_seed_iocs_count(self):
        assert len(SEED_IOCS) == 10

    def test_all_seed_iocs_have_required_fields(self):
        required = ("ioc_id", "ioc_type", "value", "threat_family",
                    "description", "severity", "mitre_techniques")
        for ioc in SEED_IOCS:
            for field in required:
                assert field in ioc, f"IOC {ioc.get('ioc_id')} missing field: {field}"

    def test_severity_values_valid(self):
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        for ioc in SEED_IOCS:
            assert ioc["severity"] in valid, f"Invalid severity: {ioc['severity']}"

    def test_all_ioc_ids_unique(self):
        ids = [ioc["ioc_id"] for ioc in SEED_IOCS]
        assert len(ids) == len(set(ids))
