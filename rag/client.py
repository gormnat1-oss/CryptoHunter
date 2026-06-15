"""
CryptoHunter RAG Client (Qdrant)

Stores and retrieves:
  - Known ransomware family IOCs (process names, mutex names, extensions)
  - Malicious JA3 fingerprints with attribution
  - MITRE ATT&CK technique descriptions for semantic matching
  - Historic incident indicators from past IR engagements

Every RAG result includes a similarity score and source provenance,
ensuring retrieved context can be cited in findings (no hallucinations).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

try:
    from qdrant_client import QdrantClient
    from qdrant_client.http.models import (
        Distance,
        PointStruct,
        VectorParams,
        Filter,
        FieldCondition,
        MatchValue,
    )
    QDRANT_AVAILABLE = True
except ImportError:
    QDRANT_AVAILABLE = False

try:
    from sentence_transformers import SentenceTransformer
    ST_AVAILABLE = True
except ImportError:
    ST_AVAILABLE = False


COLLECTION_NAME = "cryptohunter_iocs"
EMBEDDING_MODEL = "all-MiniLM-L6-v2"   # lightweight, runs on SIFT without GPU
VECTOR_DIM = 384


class RAGClient:
    """
    Vector-search RAG store backed by Qdrant.
    Falls back to an in-memory dict index when Qdrant is unavailable
    (e.g., in CI or stripped-down environments) so the agent still runs.
    """

    def __init__(
        self,
        qdrant_url: str = "http://localhost:6333",
        use_memory_fallback: bool = False,
    ) -> None:
        self._use_fallback = use_memory_fallback or not QDRANT_AVAILABLE

        if not self._use_fallback:
            self._client = QdrantClient(url=qdrant_url)
            self._embedder = (
                SentenceTransformer(EMBEDDING_MODEL)
                if ST_AVAILABLE
                else None
            )
            self._ensure_collection()
        else:
            # Simple in-memory fallback — keyword search only
            self._memory_store: list[dict[str, Any]] = []
            self._embedder = None

    # ── Public API ────────────────────────────────────────────────────────────

    def query(
        self,
        query_text: str,
        top_k: int = 5,
        filter_payload: Optional[dict] = None,
    ) -> list[dict[str, Any]]:
        """
        Semantic search for IOCs matching query_text.
        Returns list of dicts with: id, score, payload (ioc data).
        """
        if self._use_fallback or self._embedder is None:
            return self._fallback_query(query_text, top_k)

        embedding = self._embed(query_text)
        qdrant_filter = self._build_filter(filter_payload) if filter_payload else None

        results = self._client.search(
            collection_name=COLLECTION_NAME,
            query_vector=embedding,
            limit=top_k,
            query_filter=qdrant_filter,
            with_payload=True,
        )

        return [
            {
                "ioc_id": str(hit.id),
                "score": round(hit.score, 4),
                "source": hit.payload.get("source", "unknown"),
                "ioc_type": hit.payload.get("ioc_type"),
                "value": hit.payload.get("value"),
                "family": hit.payload.get("family"),
                "mitre_ttps": hit.payload.get("mitre_ttps", []),
                "description": hit.payload.get("description", ""),
                "severity": hit.payload.get("severity", "MEDIUM"),
                "added_at": hit.payload.get("added_at"),
            }
            for hit in results
        ]

    def upsert_ioc(self, ioc: dict[str, Any]) -> str:
        """
        Add or update an IOC record.
        ioc must contain: ioc_type, value, description.
        Returns the assigned point ID.
        """
        point_id = str(
            uuid.UUID(hashlib.md5(
                f"{ioc['ioc_type']}:{ioc['value']}".encode()
            ).hexdigest())
        )
        payload = {
            **ioc,
            "added_at": datetime.now(timezone.utc).isoformat(),
        }

        if self._use_fallback or self._embedder is None:
            self._memory_store.append({"id": point_id, "payload": payload})
            return point_id

        text_to_embed = f"{ioc.get('ioc_type','')} {ioc.get('value','')} {ioc.get('description','')}"
        embedding = self._embed(text_to_embed)

        self._client.upsert(
            collection_name=COLLECTION_NAME,
            points=[PointStruct(id=point_id, vector=embedding, payload=payload)],
        )
        return point_id

    def bulk_seed(self, iocs: list[dict[str, Any]]) -> int:
        """Seed the vector store from a JSON list of IOC dicts. Returns count inserted."""
        count = 0
        for ioc in iocs:
            try:
                self.upsert_ioc(ioc)
                count += 1
            except Exception:
                pass
        return count

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _ensure_collection(self) -> None:
        """Create the Qdrant collection if it doesn't exist yet."""
        existing = [c.name for c in self._client.get_collections().collections]
        if COLLECTION_NAME not in existing:
            self._client.create_collection(
                collection_name=COLLECTION_NAME,
                vectors_config=VectorParams(size=VECTOR_DIM, distance=Distance.COSINE),
            )

    def _embed(self, text: str) -> list[float]:
        return self._embedder.encode(text, normalize_embeddings=True).tolist()

    @staticmethod
    def _build_filter(payload: dict) -> "Filter":
        conditions = [
            FieldCondition(key=k, match=MatchValue(value=v))
            for k, v in payload.items()
        ]
        return Filter(must=conditions)

    def _fallback_query(self, query: str, top_k: int) -> list[dict[str, Any]]:
        """Keyword-based search when Qdrant is unavailable."""
        query_lower = query.lower()
        scored = []
        for item in self._memory_store:
            p = item["payload"]
            text = f"{p.get('ioc_type','')} {p.get('value','')} {p.get('description','')}".lower()
            score = sum(1 for word in query_lower.split() if word in text) / max(len(query_lower.split()), 1)
            if score > 0:
                scored.append((score, item))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [
            {
                "ioc_id": item["id"],
                "score": round(score, 4),
                "source": item["payload"].get("source", "memory_fallback"),
                **{k: item["payload"].get(k) for k in ("ioc_type", "value", "family", "mitre_ttps", "description", "severity")},
            }
            for score, item in scored[:top_k]
        ]


# ── Seed data (representative IOC catalogue) ──────────────────────────────────

SEED_IOCS: list[dict[str, Any]] = [
    # Ransomware process names
    {"ioc_type": "process_name", "value": "tasksche.exe",  "family": "WannaCry",   "mitre_ttps": ["T1486"], "severity": "CRITICAL", "description": "WannaCry ransomware main executable", "source": "CISA"},
    {"ioc_type": "process_name", "value": "wanakiwi.exe",  "family": "WannaCry",   "mitre_ttps": ["T1486"], "severity": "CRITICAL", "description": "WannaCry decryptor (presence = active incident)", "source": "CISA"},
    {"ioc_type": "process_name", "value": "mssecsvc.exe",  "family": "WannaCry",   "mitre_ttps": ["T1486", "T1021.002"], "severity": "CRITICAL", "description": "WannaCry SMB propagation service", "source": "CISA"},
    {"ioc_type": "process_name", "value": "conhost.exe",   "family": "generic",    "mitre_ttps": ["T1036"], "severity": "MEDIUM",   "description": "Commonly used for LOLBin abuse", "source": "internal"},
    # Ransomware file extensions
    {"ioc_type": "file_extension", "value": ".wncry",      "family": "WannaCry",   "mitre_ttps": ["T1486"], "severity": "CRITICAL", "description": "WannaCry encrypted file extension", "source": "CISA"},
    {"ioc_type": "file_extension", "value": ".locked",     "family": "multiple",   "mitre_ttps": ["T1486"], "severity": "HIGH",     "description": "Generic ransomware extension", "source": "internal"},
    {"ioc_type": "file_extension", "value": ".ryuk",       "family": "Ryuk",       "mitre_ttps": ["T1486"], "severity": "CRITICAL", "description": "Ryuk ransomware extension", "source": "CISA"},
    # Network IOCs
    {"ioc_type": "ja3_hash",  "value": "e7d705a3286e19ea42f587b6b0dd5940", "family": "CobaltStrike", "mitre_ttps": ["T1071.001"], "severity": "CRITICAL", "description": "Cobalt Strike default JA3 fingerprint", "source": "threat_intel"},
    {"ioc_type": "ja3_hash",  "value": "51c64c77e60f3980eea90869b68c58a8", "family": "Metasploit",   "mitre_ttps": ["T1071.001"], "severity": "HIGH",     "description": "Metasploit Meterpreter TLS fingerprint", "source": "threat_intel"},
    # Commands
    {"ioc_type": "cmdline",   "value": "vssadmin delete shadows /all", "family": "ransomware_generic", "mitre_ttps": ["T1490"], "severity": "CRITICAL", "description": "Shadow copy deletion — precedes encryption", "source": "MITRE"},
    {"ioc_type": "cmdline",   "value": "bcdedit /set recoveryenabled no", "family": "ransomware_generic", "mitre_ttps": ["T1490"], "severity": "HIGH",   "description": "Disables recovery environment", "source": "MITRE"},
    # Crypto DLLs
    {"ioc_type": "dll_name",  "value": "libsodium.dll",   "family": "multiple",   "mitre_ttps": ["T1486"], "severity": "HIGH",   "description": "Modern crypto lib; unusual in non-dev processes", "source": "internal"},
    # Mining
    {"ioc_type": "network_pattern", "value": "stratum+tcp", "family": "cryptominer", "mitre_ttps": ["T1496"], "severity": "HIGH", "description": "Cryptocurrency mining Stratum protocol", "source": "internal"},
]
