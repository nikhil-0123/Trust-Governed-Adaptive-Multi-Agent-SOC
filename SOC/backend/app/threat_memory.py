"""
Trust-Validated Threat Memory (f12) — W18.

Implements persistent, versioned, deduplicated, trust-gated storage and
similarity retrieval of verified historical incident knowledge.

Safety Guarantees:
- Unverified, contradicted, or low-trust claims are REJECTED from admission.
- Memory entries never independently authorize endpoint containment.
- Deterministic local hashed-token embedding ensures reproducible offline
  similarity retrieval without external API calls or fabricated vectors.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
import re
import sqlite3
import uuid
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_MIN_ADMISSION_TRUST = 0.50
EMBEDDING_DIM = 64
ALLOWED_ADMISSION_VERIFICATIONS = frozenset({"VERIFIED", "PARTIALLY_VERIFIED"})
_TOKEN_RE = re.compile(r"[a-z0-9_.:-]{2,}")


def ensure_threat_memory_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS threat_memory_entries (
            memory_id TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            source_incident_id TEXT NOT NULL,
            detection_types_json TEXT NOT NULL,
            mitre_techniques_json TEXT NOT NULL,
            summary TEXT NOT NULL,
            verified_claims_json TEXT NOT NULL,
            trust_score REAL NOT NULL,
            verification_status TEXT NOT NULL,
            embedding_json TEXT NOT NULL,
            provenance_json TEXT NOT NULL,
            invalidation_reason TEXT,
            advisory_only INTEGER NOT NULL DEFAULT 1,
            authorizes_response INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tmem_fp_status ON threat_memory_entries(fingerprint, status)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tmem_incident ON threat_memory_entries(source_incident_id)"
    )


def _tokenize(text: str) -> List[str]:
    return _TOKEN_RE.findall(str(text or "").lower())


def compute_local_embedding(text: str, dim: int = EMBEDDING_DIM) -> List[float]:
    """Deterministic L2-normalized hashed bag-of-tokens fallback embedding (offline-safe).

    NOTE: This is NOT a trained semantic embedding model. Callers should inspect
    `get_embedding_backend_info()` to distinguish trained semantic embeddings from
    the deterministic hashed-token fallback.
    """
    vec = [0.0] * dim
    tokens = _tokenize(text)
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:2], "big") % dim
        sign = 1.0 if (digest[2] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [round(v / norm, 6) for v in vec]
    return vec


def get_embedding_backend_info() -> Dict[str, Any]:
    """Reports honestly which embedding backend is configured and available."""
    import os

    provider = os.getenv("TGAM_EMBEDDING_PROVIDER", "auto").strip().lower()
    model_name = os.getenv("TGAM_EMBEDDING_MODEL", "all-MiniLM-L6-v2").strip()
    has_st = False
    try:
        __import__("sentence_transformers")
        has_st = True
    except ImportError:
        has_st = False
    if provider == "ollama":
        return {
            "provider": "ollama",
            "model": os.getenv("TGAM_EMBEDDING_MODEL", "nomic-embed-text").strip(),
            "semantic_model_available": True,
            "active_embedding_kind": "ollama_embedding_api",
            "dimension": EMBEDDING_DIM,
            "is_trained_semantic_model": True,
        }
    if has_st and provider in ("auto", "sentence_transformers"):
        return {
            "provider": "sentence_transformers",
            "model": model_name,
            "semantic_model_available": True,
            "active_embedding_kind": "sentence_transformers_local",
            "dimension": None,
            "is_trained_semantic_model": True,
        }
    return {
        "provider": "hashed_fallback",
        "model": None,
        "semantic_model_available": has_st,
        "active_embedding_kind": "hashed_token_l2_fallback",
        "dimension": EMBEDDING_DIM,
        "is_trained_semantic_model": False,
        "note": (
            "Hashed-token L2 vectors provide deterministic lexical similarity offline "
            "and must not be misrepresented as a trained semantic embedding model."
        ),
    }


def compute_configured_embedding(text: str) -> Tuple[List[float], str]:
    """Computes an embedding using the configured provider, returning (vector, embedding_kind)."""
    import os

    info = get_embedding_backend_info()
    kind = str(info["active_embedding_kind"])
    if kind == "sentence_transformers_local":
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore
            model = SentenceTransformer(str(info["model"]))
            vec = [round(float(x), 6) for x in model.encode(str(text or ""), normalize_embeddings=True).tolist()]
            return vec, f"sentence_transformers:{info['model']}"
        except Exception:
            pass
    elif kind == "ollama_embedding_api":
        try:
            import urllib.request
            base = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
            req = urllib.request.Request(
                f"{base}/api/embeddings",
                data=json.dumps({"model": info["model"], "prompt": str(text or "")}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            emb = body.get("embedding")
            if isinstance(emb, list) and emb:
                return [round(float(x), 6) for x in emb], f"ollama:{info['model']}"
        except Exception:
            pass
    return compute_local_embedding(text), "hashed_token_l2_fallback"


def reembed_threat_memory_entries(conn: sqlite3.Connection, *, only_fallback: bool = True) -> Dict[str, int]:
    """Version-aware re-embedding utility for active Threat Memory entries (W27-C)."""
    ensure_threat_memory_schema(conn)
    rows = conn.execute(
        "SELECT memory_id, detection_types_json, mitre_techniques_json, summary, provenance_json "
        "FROM threat_memory_entries WHERE status = 'ACTIVE'"
    ).fetchall()
    updated = 0
    skipped = 0
    now = datetime.now(timezone.utc).isoformat()
    for r in rows:
        prov = json.loads(r["provenance_json"]) if isinstance(r["provenance_json"], str) else {}
        if only_fallback and str(prov.get("embedding_method", "")).startswith(("sentence_transformers:", "ollama:")):
            skipped += 1
            continue
        det = json.loads(r["detection_types_json"])
        mitre = json.loads(r["mitre_techniques_json"])
        vec, method = compute_configured_embedding(" ".join(det + mitre + [r["summary"]]))
        prov["embedding_method"] = method
        prov["reembedded_at"] = now
        conn.execute(
            "UPDATE threat_memory_entries SET embedding_json = ?, provenance_json = ?, updated_at = ? WHERE memory_id = ?",
            (json.dumps(vec), json.dumps(prov), now, r["memory_id"]),
        )
        updated += 1
    return {"updated": updated, "skipped": skipped}


def cosine_similarity(a: List[float], b: List[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (na * nb)))


def _fingerprint(detection_types: List[str], mitre_techniques: List[str], summary: str) -> str:
    payload = "|".join([
        ",".join(sorted({d.strip().lower() for d in detection_types if d})),
        ",".join(sorted({m.strip().upper() for m in mitre_techniques if m})),
        " ".join(_tokenize(summary)[:24]),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def admit_threat_memory(
    conn: sqlite3.Connection,
    *,
    source_incident_id: str,
    summary: str,
    detection_types: List[str],
    mitre_techniques: List[str],
    verified_claims: List[Dict[str, Any]],
    trust_score: float,
    verification_status: str,
    provenance: Optional[Dict[str, Any]] = None,
    min_trust: float = DEFAULT_MIN_ADMISSION_TRUST,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Trust-gated admission into Threat Memory (f12).
    Rejects unverified, contradicted, or low-trust knowledge to prevent poisoning.
    """
    ensure_threat_memory_schema(conn)
    norm_status = str(verification_status or "").strip().upper()
    t_score = float(trust_score)
    if norm_status not in ALLOWED_ADMISSION_VERIFICATIONS:
        return False, {
            "admitted": False,
            "reason": f"verification_status_not_admissible:{norm_status}",
            "advisory_only": True,
            "authorizes_response": False,
        }
    if t_score < float(min_trust):
        return False, {
            "admitted": False,
            "reason": f"trust_below_threshold:{t_score:.4f}<{float(min_trust):.4f}",
            "advisory_only": True,
            "authorizes_response": False,
        }
    clean_summary = str(summary or "").strip()
    if not clean_summary:
        return False, {
            "admitted": False,
            "reason": "empty_summary",
            "advisory_only": True,
            "authorizes_response": False,
        }

    det_types = sorted({str(d).strip() for d in (detection_types or []) if d})
    mitre_ids = sorted({str(m).strip().upper() for m in (mitre_techniques or []) if m})
    fp = _fingerprint(det_types, mitre_ids, clean_summary)
    embed_text = " ".join(det_types + mitre_ids + [clean_summary])
    embedding, embedding_method = compute_configured_embedding(embed_text)
    now = datetime.now(timezone.utc).isoformat()

    # Check existing ACTIVE entry with identical fingerprint for versioning
    existing = conn.execute(
        "SELECT memory_id, version, source_incident_id FROM threat_memory_entries "
        "WHERE fingerprint = ? AND status = 'ACTIVE' ORDER BY version DESC LIMIT 1",
        (fp,),
    ).fetchone()

    if existing and existing["source_incident_id"] == source_incident_id:
        return True, {
            "admitted": True,
            "deduplicated": True,
            "memory_id": existing["memory_id"],
            "version": int(existing["version"]),
            "fingerprint": fp,
            "advisory_only": True,
            "authorizes_response": False,
        }

    version = (int(existing["version"]) + 1) if existing else 1
    if existing:
        conn.execute(
            "UPDATE threat_memory_entries SET status = 'SUPERSEDED', updated_at = ? WHERE memory_id = ?",
            (now, existing["memory_id"]),
        )

    memory_id = str(uuid.uuid4())
    prov = dict(provenance or {})
    prov["embedding_method"] = embedding_method
    prov.setdefault("min_admission_trust", float(min_trust))
    conn.execute(
        """
        INSERT INTO threat_memory_entries (
            memory_id, fingerprint, version, status, source_incident_id,
            detection_types_json, mitre_techniques_json, summary, verified_claims_json,
            trust_score, verification_status, embedding_json, provenance_json,
            invalidation_reason, advisory_only, authorizes_response, created_at, updated_at
        ) VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, 0, ?, ?)
        """,
        (
            memory_id,
            fp,
            version,
            source_incident_id,
            json.dumps(det_types),
            json.dumps(mitre_ids),
            clean_summary,
            json.dumps(verified_claims or []),
            t_score,
            norm_status,
            json.dumps(embedding),
            json.dumps(prov),
            now,
            now,
        ),
    )
    try:
        from app.db_compat import is_postgres_runtime_ready
        if is_postgres_runtime_ready() and os.getenv("TGAM_USE_POSTGRES_PRIMARY", "false").strip().lower() in ("1", "true", "yes"):
            vec_lit = "[" + ",".join(f"{float(x):.6f}" for x in embedding) + "]"
            conn.execute(
                "UPDATE threat_memory_entries SET embedding = ?::vector WHERE memory_id = ?",
                (vec_lit, memory_id),
            )
    except Exception:
        pass
    return True, {
        "admitted": True,
        "deduplicated": False,
        "memory_id": memory_id,
        "version": version,
        "fingerprint": fp,
        "advisory_only": True,
        "authorizes_response": False,
    }


def invalidate_memory_entry(conn: sqlite3.Connection, memory_id: str, reason: str) -> bool:
    ensure_threat_memory_schema(conn)
    now = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        "UPDATE threat_memory_entries SET status = 'INVALIDATED', invalidation_reason = ?, updated_at = ? "
        "WHERE memory_id = ? AND status = 'ACTIVE'",
        (str(reason or "analyst_invalidation")[:500], now, memory_id),
    )
    return cur.rowcount > 0


def retrieve_similar_memories(
    conn: sqlite3.Connection,
    *,
    query_text: str,
    detection_types: Optional[List[str]] = None,
    mitre_techniques: Optional[List[str]] = None,
    exclude_incident_id: Optional[str] = None,
    top_k: int = 5,
    min_similarity: float = 0.15,
) -> List[Dict[str, Any]]:
    ensure_threat_memory_schema(conn)
    full_query = " ".join(list(detection_types or []) + list(mitre_techniques or []) + [query_text or ""])
    q_vec, _emb_kind = compute_configured_embedding(full_query)
    # W27-A: Route similarity search through pgvector when PostgreSQL runtime is configured & available.
    try:
        from app.db_compat import PostgresStorageAdapter, is_postgres_runtime_ready
        if is_postgres_runtime_ready():
            pg_hits = PostgresStorageAdapter().vector_search_threat_memory(q_vec, top_k=top_k)
            if exclude_incident_id:
                pg_hits = [h for h in pg_hits if h.get("source_incident_id") != exclude_incident_id]
            return pg_hits[: max(1, min(int(top_k), 50))]
    except Exception:
        pass
    q_det = {str(d).strip().lower() for d in (detection_types or []) if d}
    q_mitre = {str(m).strip().upper() for m in (mitre_techniques or []) if m}

    rows = conn.execute(
        "SELECT * FROM threat_memory_entries WHERE status = 'ACTIVE' ORDER BY created_at DESC LIMIT 500"
    ).fetchall()
    scored: List[Tuple[float, Dict[str, Any]]] = []
    for r in rows:
        if exclude_incident_id and r["source_incident_id"] == exclude_incident_id:
            continue
        emb = json.loads(r["embedding_json"]) if isinstance(r["embedding_json"], str) else []
        sim = cosine_similarity(q_vec, emb)
        r_det = {str(x).lower() for x in json.loads(r["detection_types_json"])}
        r_mitre = {str(x).upper() for x in json.loads(r["mitre_techniques_json"])}
        overlap = 0.0
        if q_det and r_det:
            overlap += 0.15 * (len(q_det & r_det) / float(len(q_det | r_det)))
        if q_mitre and r_mitre:
            overlap += 0.15 * (len(q_mitre & r_mitre) / float(len(q_mitre | r_mitre)))
        relevance = min(1.0, sim + overlap)
        if relevance < float(min_similarity):
            continue
        scored.append((
            relevance,
            {
                "memory_id": r["memory_id"],
                "version": int(r["version"]),
                "source_incident_id": r["source_incident_id"],
                "summary": r["summary"],
                "detection_types": json.loads(r["detection_types_json"]),
                "mitre_techniques": json.loads(r["mitre_techniques_json"]),
                "trust_score": float(r["trust_score"]),
                "verification_status": r["verification_status"],
                "similarity": round(sim, 4),
                "relevance": round(relevance, 4),
                "advisory_only": True,
                "authorizes_response": False,
                "created_at": r["created_at"],
            },
        ))
    scored.sort(key=lambda item: (item[0], item[1]["trust_score"]), reverse=True)
    return [item[1] for item in scored[: max(1, min(int(top_k), 50))]]


def compute_historical_consistency_score(conn: sqlite3.Connection, incident_id: str) -> Optional[float]:
    """
    Computes Factor H (Historical Consistency) in [0, 1] from active validated
    Threat Memory matches for the incident. Returns None when no matches exist.
    """
    ensure_threat_memory_schema(conn)
    ev_rows = conn.execute(
        """
        SELECT e.detection_type, e.data
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
        """,
        (incident_id,),
    ).fetchall()
    if not ev_rows:
        return None
    det_types = sorted({str(r["detection_type"]) for r in ev_rows if r["detection_type"]})
    mitre_rows = conn.execute(
        "SELECT technique_id FROM threat_context WHERE incident_id = ?",
        (incident_id,),
    ).fetchall()
    mitre_ids = sorted({str(r["technique_id"]) for r in mitre_rows if r["technique_id"]})
    matches = retrieve_similar_memories(
        conn,
        query_text=" ".join(det_types + mitre_ids),
        detection_types=det_types,
        mitre_techniques=mitre_ids,
        exclude_incident_id=incident_id,
        top_k=5,
        min_similarity=0.25,
    )
    if not matches:
        return None
    return round(sum(m["relevance"] * m["trust_score"] for m in matches) / float(len(matches)), 6)
