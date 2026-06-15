"""
Qdrant-backed RAG store for ransomware / threat-intel IOCs.

Falls back gracefully to a curated in-memory dataset when Qdrant or
sentence-transformers are unavailable, so the agent runs on a minimal SIFT
install without GPU or extra packages.
"""
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..config import EMBEDDING_MODEL, QDRANT_COLLECTION, QDRANT_HOST, QDRANT_PORT

# Optional imports — agent still works without them
try:
    from qdrant_client import QdrantClient
    from qdrant_client.models import Distance, PointStruct, VectorParams
    _QDRANT_OK = True
except ImportError:
    _QDRANT_OK = False

try:
    from sentence_transformers import SentenceTransformer
    _ST_OK = True
except ImportError:
    _ST_OK = False


# ── Embedded seed IOC knowledge base ──────────────────────────────────────────
# This set is always available as a fallback and seeds an empty Qdrant collection.

SEED_IOCS: List[Dict[str, Any]] = [
    {
        "ioc_id": "R001",
        "ioc_type": "behavior",
        "value": "vssadmin delete shadows /all /quiet",
        "threat_family": "Generic Ransomware",
        "description": "Shadow copy deletion — universally observed in ransomware pre-encryption stage to prevent volume snapshot recovery.",
        "severity": "CRITICAL",
        "mitre_techniques": ["T1490"],
        "references": ["https://attack.mitre.org/techniques/T1490/"],
    },
    {
        "ioc_id": "R002",
        "ioc_type": "behavior",
        "value": "wbadmin delete catalog -quiet",
        "threat_family": "Generic Ransomware",
        "description": "Windows backup catalog deletion to block WBAdmin-based recovery.",
        "severity": "CRITICAL",
        "mitre_techniques": ["T1490"],
        "references": [],
    },
    {
        "ioc_id": "R003",
        "ioc_type": "behavior",
        "value": "PAGE_EXECUTE_READWRITE no backing file",
        "threat_family": "Generic Process Injection",
        "description": "Memory region with RWX protection and no file-backed VMA — classic reflective shellcode injection indicator.",
        "severity": "CRITICAL",
        "mitre_techniques": ["T1055", "T1055.001"],
        "references": ["https://attack.mitre.org/techniques/T1055/"],
    },
    {
        "ioc_id": "R004",
        "ioc_type": "process_name",
        "value": "MsMpEng.exe spawned by unusual parent",
        "threat_family": "LockBit 3.0",
        "description": "LockBit 3.0 masquerades as Windows Defender by spawning a process named MsMpEng.exe from a non-standard parent.",
        "severity": "HIGH",
        "mitre_techniques": ["T1036.005"],
        "references": [],
    },
    {
        "ioc_id": "R005",
        "ioc_type": "behavior",
        "value": "regular beaconing over TLS port 443",
        "threat_family": "Generic C2",
        "description": "Periodic HTTPS connection at fixed intervals (±5 s jitter) is a strong C2 beaconing indicator.",
        "severity": "HIGH",
        "mitre_techniques": ["T1071.001", "T1573.002"],
        "references": [],
    },
    {
        "ioc_id": "R006",
        "ioc_type": "behavior",
        "value": "conhost.exe child of ransomware process",
        "threat_family": "BlackCat/ALPHV",
        "description": "BlackCat spawns conhost.exe to execute system commands during the encryption phase.",
        "severity": "HIGH",
        "mitre_techniques": ["T1059.003"],
        "references": [],
    },
    {
        "ioc_id": "R007",
        "ioc_type": "behavior",
        "value": "bcdedit /set recoveryenabled no",
        "threat_family": "Generic Ransomware",
        "description": "Disables Windows Recovery Environment to prevent boot-time restoration.",
        "severity": "CRITICAL",
        "mitre_techniques": ["T1490"],
        "references": [],
    },
    {
        "ioc_id": "R008",
        "ioc_type": "behavior",
        "value": "self-signed TLS cert high entropy domain",
        "threat_family": "Generic C2",
        "description": "TLS handshake to a domain with a self-signed certificate and high character-entropy name — typical of DGA-based C2 infrastructure.",
        "severity": "HIGH",
        "mitre_techniques": ["T1568.002", "T1573"],
        "references": [],
    },
    {
        "ioc_id": "R009",
        "ioc_type": "behavior",
        "value": "unusual DLL loaded by lsass.exe",
        "threat_family": "Generic Credential Dumping",
        "description": "Unknown or unsigned DLL loaded into lsass address space — indicative of credential harvesting via injection.",
        "severity": "CRITICAL",
        "mitre_techniques": ["T1003.001"],
        "references": ["https://attack.mitre.org/techniques/T1003/001/"],
    },
    {
        "ioc_id": "R010",
        "ioc_type": "behavior",
        "value": "large outbound data transfer encrypted port 443",
        "threat_family": "Generic Exfiltration",
        "description": "Sustained high-volume outbound TLS traffic to a single external IP — characteristic of staged data exfiltration.",
        "severity": "HIGH",
        "mitre_techniques": ["T1048.002"],
        "references": [],
    },
]


# ── Store class ────────────────────────────────────────────────────────────────

class ThreatIntelStore:
    """
    Semantic search over ransomware / DFIR IOCs.

    When Qdrant + sentence-transformers are available, embeddings are computed
    and stored for cosine-similarity retrieval.  Otherwise, keyword overlap is
    used as a fallback scorer — good enough for the expected query vocabulary.
    """

    def __init__(self) -> None:
        self._use_qdrant = _QDRANT_OK and _ST_OK
        self._client: Optional[Any] = None
        self._model: Optional[Any] = None
        # Per-instance copy so add_ioc() doesn't mutate the module-level SEED_IOCS
        self._iocs: List[Dict] = list(SEED_IOCS)

        if self._use_qdrant:
            try:
                self._client = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT)
                self._model = SentenceTransformer(EMBEDDING_MODEL)
                self._ensure_collection()
            except Exception as exc:
                print(f"[WARN] Qdrant init failed ({exc}), using keyword fallback.")
                self._use_qdrant = False

    # ── Setup ──────────────────────────────────────────────────────────────────

    def _ensure_collection(self) -> None:
        existing = {c.name for c in self._client.get_collections().collections}
        if QDRANT_COLLECTION not in existing:
            self._client.create_collection(
                collection_name=QDRANT_COLLECTION,
                vectors_config=VectorParams(size=384, distance=Distance.COSINE),
            )
            self._upsert_iocs(SEED_IOCS)

    def _upsert_iocs(self, iocs: List[Dict]) -> None:
        points = []
        for ioc in iocs:
            text = f"{ioc['threat_family']} {ioc['value']} {ioc['description']}"
            vector = self._model.encode(text).tolist()
            points.append(
                PointStruct(id=str(uuid.uuid4()), vector=vector, payload=ioc)
            )
        self._client.upsert(collection_name=QDRANT_COLLECTION, points=points)

    # ── Public API ─────────────────────────────────────────────────────────────

    def query(self, query_text: str, top_k: int = 5) -> List[Dict]:
        """Return the top_k most relevant IOC records for query_text."""
        if self._use_qdrant and self._client and self._model:
            try:
                vector = self._model.encode(query_text).tolist()
                hits = self._client.search(
                    collection_name=QDRANT_COLLECTION,
                    query_vector=vector,
                    limit=top_k,
                    with_payload=True,
                )
                return [{**h.payload, "similarity_score": round(h.score, 4)} for h in hits]
            except Exception as exc:
                print(f"[WARN] Qdrant query failed ({exc}), falling back to keyword.")

        # Keyword-overlap fallback
        q_words = set(query_text.lower().split())
        scored: List[Dict] = []
        for ioc in self._iocs:
            blob = f"{ioc['threat_family']} {ioc['value']} {ioc['description']}".lower()
            score = sum(1 for w in q_words if w in blob) / max(len(q_words), 1)
            if score > 0:
                scored.append({**ioc, "similarity_score": round(score, 4)})

        scored.sort(key=lambda x: x["similarity_score"], reverse=True)
        return scored[:top_k]

    def add_ioc(self, ioc_record: Dict) -> None:
        """Ingest a new IOC at runtime (e.g. from a fresh threat feed)."""
        if self._use_qdrant and self._model:
            self._upsert_iocs([ioc_record])
        else:
            self._iocs.append(ioc_record)
