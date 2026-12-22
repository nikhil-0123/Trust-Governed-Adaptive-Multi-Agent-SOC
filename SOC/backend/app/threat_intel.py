"""
Threat Intelligence Store, STIX 2.1 Bundle Ingestion, TAXII 2.1 Refresh Client,
and Advisory IOC Matching (W13).

Safety Guarantees:
- Never fabricates threat intelligence feeds or indicators.
- External TAXII refresh is strictly optional and disabled unless URL/credentials
  are explicitly configured.
- All matches are advisory-only context and NEVER override governance decisions.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

SUPPORTED_IOC_TYPES = frozenset({"ip", "domain", "sha256", "sha1", "md5", "url"})

_STIX_PATTERN_RE = re.compile(
    r"\[\s*(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|file:hashes\.'?(SHA-256|SHA-1|MD5)'?)\s*=\s*'([^']+)'\s*\]",
    re.IGNORECASE,
)


def ensure_threat_intel_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS threat_intel_iocs (
            ioc_id TEXT PRIMARY KEY,
            ioc_type TEXT NOT NULL,
            ioc_value TEXT NOT NULL,
            source TEXT NOT NULL,
            confidence REAL NOT NULL,
            description TEXT,
            stix_id TEXT,
            expires_at TEXT,
            ingested_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ti_type_val ON threat_intel_iocs(ioc_type, ioc_value)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_threat_intel (
            incident_id TEXT NOT NULL,
            detection_event_id TEXT NOT NULL,
            ioc_id TEXT NOT NULL,
            ioc_type TEXT NOT NULL,
            ioc_value TEXT NOT NULL,
            source TEXT NOT NULL,
            confidence REAL NOT NULL,
            description TEXT,
            stix_id TEXT,
            expires_at TEXT,
            advisory_only INTEGER NOT NULL DEFAULT 1,
            overrides_governance INTEGER NOT NULL DEFAULT 0,
            matched_at TEXT NOT NULL,
            PRIMARY KEY (incident_id, detection_event_id, ioc_id)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_iti_incident ON incident_threat_intel(incident_id)"
    )


def normalize_ioc(ioc_type: str, raw_value: str) -> Tuple[str, str]:
    t = str(ioc_type or "").strip().lower()
    v = str(raw_value or "").strip()
    if t not in SUPPORTED_IOC_TYPES or not v:
        raise ValueError(f"Unsupported or empty IOC ({ioc_type!r}, {raw_value!r})")
    if t == "ip":
        v = str(ipaddress.ip_address(v))
    elif t == "domain":
        v = v.lower().rstrip(".")
    elif t in ("sha256", "sha1", "md5"):
        v = v.lower()
        expected_len = {"sha256": 64, "sha1": 40, "md5": 32}[t]
        if len(v) != expected_len or not all(c in "0123456789abcdef" for c in v):
            raise ValueError(f"Invalid {t} hash format")
    elif t == "url":
        parsed = urllib.parse.urlparse(v)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError("URL IOC must include http/https scheme and host")
        v = parsed.geturl()
    return t, v


def _ioc_id(ioc_type: str, ioc_value: str, source: str) -> str:
    return hashlib.sha256(f"{ioc_type}|{ioc_value}|{source}".encode("utf-8")).hexdigest()


def _parse_iso_utc(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def upsert_ioc(
    conn: sqlite3.Connection,
    *,
    ioc_type: str,
    ioc_value: str,
    source: str,
    confidence: float = 0.7,
    description: str = "",
    stix_id: Optional[str] = None,
    expires_at: Optional[str] = None,
) -> Dict[str, Any]:
    ensure_threat_intel_schema(conn)
    norm_type, norm_val = normalize_ioc(ioc_type, ioc_value)
    clean_source = str(source or "local_feed").strip() or "local_feed"
    conf = max(0.0, min(1.0, float(confidence)))
    iid = _ioc_id(norm_type, norm_val, clean_source)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO threat_intel_iocs (
            ioc_id, ioc_type, ioc_value, source, confidence, description, stix_id, expires_at, ingested_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(ioc_id) DO UPDATE SET
            confidence = excluded.confidence,
            description = excluded.description,
            stix_id = COALESCE(excluded.stix_id, threat_intel_iocs.stix_id),
            expires_at = excluded.expires_at,
            ingested_at = excluded.ingested_at
        """,
        (iid, norm_type, norm_val, clean_source, conf, str(description or "")[:500], stix_id, expires_at, now_iso),
    )
    return {
        "ioc_id": iid,
        "ioc_type": norm_type,
        "ioc_value": norm_val,
        "source": clean_source,
        "confidence": conf,
        "stix_id": stix_id,
        "expires_at": expires_at,
    }


def ingest_stix_bundle(
    conn: sqlite3.Connection,
    bundle: Dict[str, Any],
    *,
    source: str = "stix_bundle",
) -> Dict[str, Any]:
    """Parses and ingests STIX 2.1 `indicator` objects with deduplication and validation."""
    ensure_threat_intel_schema(conn)
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("Input must be a valid STIX 2.1 bundle object")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("STIX bundle 'objects' must be a list")

    ingested = 0
    skipped = 0
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            skipped += 1
            continue
        pattern = str(obj.get("pattern") or "")
        match = _STIX_PATTERN_RE.search(pattern)
        if not match:
            skipped += 1
            continue
        key_kind = match.group(1).lower()
        hash_kind = (match.group(2) or "").lower()
        raw_val = match.group(3)
        if key_kind.startswith(("ipv4", "ipv6")):
            ioc_type = "ip"
        elif key_kind.startswith("domain"):
            ioc_type = "domain"
        elif key_kind.startswith("url"):
            ioc_type = "url"
        elif hash_kind == "sha-256":
            ioc_type = "sha256"
        elif hash_kind == "sha-1":
            ioc_type = "sha1"
        elif hash_kind == "md5":
            ioc_type = "md5"
        else:
            skipped += 1
            continue

        raw_conf = obj.get("confidence")
        conf = (float(raw_conf) / 100.0) if isinstance(raw_conf, (int, float)) and raw_conf > 1 else (
            float(raw_conf) if isinstance(raw_conf, (int, float)) else 0.7
        )
        try:
            upsert_ioc(
                conn,
                ioc_type=ioc_type,
                ioc_value=raw_val,
                source=source,
                confidence=conf,
                description=str(obj.get("name") or obj.get("description") or ""),
                stix_id=str(obj.get("id")) if obj.get("id") else None,
                expires_at=str(obj.get("valid_until")) if obj.get("valid_until") else None,
            )
            ingested += 1
        except ValueError:
            skipped += 1

    return {"ingested": ingested, "skipped": skipped, "source": source}


def refresh_taxii_feed(
    conn: sqlite3.Connection,
    *,
    collection_url: Optional[str] = None,
    api_token: Optional[str] = None,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Optional TAXII 2.1 HTTP refresh using explicitly configured credentials."""
    url = (collection_url or os.getenv("TAXII_COLLECTION_URL", "")).strip()
    token = (api_token or os.getenv("TAXII_API_TOKEN", "")).strip()
    if not url:
        return {"status": "UNCONFIGURED", "ingested": 0, "skipped": 0}
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/taxii+json;version=2.1")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        bundle = json.loads(resp.read().decode("utf-8"))
    res = ingest_stix_bundle(conn, bundle, source=f"taxii:{urllib.parse.urlparse(url).hostname or 'feed'}")
    return {"status": "REFRESHED", **res}


def match_event_against_iocs(
    conn: sqlite3.Connection,
    event_data: Dict[str, Any],
    *,
    now_dt: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Matches normalized event fields against active (non-expired) IOCs (advisory-only)."""
    ensure_threat_intel_schema(conn)
    ref_now = now_dt or datetime.now(timezone.utc)
    inner = event_data.get("evidence") if isinstance(event_data.get("evidence"), dict) else {}

    candidates: List[Tuple[str, str]] = []
    for raw_ip in (event_data.get("source_ip"), inner.get("source_ip"), inner.get("remote_ip"), inner.get("destination_ip")):
        if raw_ip:
            try:
                candidates.append(normalize_ioc("ip", str(raw_ip)))
            except ValueError:
                pass
    for raw_dom in (inner.get("domain"), inner.get("query_name"), inner.get("dns_query")):
        if raw_dom:
            try:
                candidates.append(normalize_ioc("domain", str(raw_dom)))
            except ValueError:
                pass
    for h_key, h_type in (("sha256", "sha256"), ("sha1", "sha1"), ("md5", "md5")):
        if inner.get(h_key):
            try:
                candidates.append(normalize_ioc(h_type, str(inner[h_key])))
            except ValueError:
                pass

    if not candidates:
        return []

    matches: List[Dict[str, Any]] = []
    seen: set = set()
    for ioc_type, ioc_value in candidates:
        rows = conn.execute(
            "SELECT ioc_id, ioc_type, ioc_value, source, confidence, description, stix_id, expires_at "
            "FROM threat_intel_iocs WHERE ioc_type = ? AND ioc_value = ?",
            (ioc_type, ioc_value),
        ).fetchall()
        for r in rows:
            exp = _parse_iso_utc(r["expires_at"])
            if exp is not None and exp <= ref_now:
                continue
            if r["ioc_id"] in seen:
                continue
            seen.add(r["ioc_id"])
            matches.append({
                "ioc_id": r["ioc_id"],
                "ioc_type": r["ioc_type"],
                "ioc_value": r["ioc_value"],
                "source": r["source"],
                "confidence": r["confidence"],
                "description": r["description"],
                "stix_id": r["stix_id"],
                "expires_at": r["expires_at"],
                "advisory_only": True,
                "overrides_governance": False,
            })
    return matches


def record_incident_ioc_matches(
    conn: sqlite3.Connection,
    incident_id: str,
    detection_event_id: str,
    event_data: Dict[str, Any],
    *,
    now_dt: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """
    Matches event evidence against active IOCs and persists deduplicated
    advisory-only incident threat-intelligence matches (never overrides governance).
    """
    ensure_threat_intel_schema(conn)
    matches = match_event_against_iocs(conn, event_data, now_dt=now_dt)
    if not matches:
        return []
    matched_at = (now_dt or datetime.now(timezone.utc)).isoformat()
    for m in matches:
        conn.execute(
            """
            INSERT OR IGNORE INTO incident_threat_intel (
                incident_id, detection_event_id, ioc_id, ioc_type, ioc_value,
                source, confidence, description, stix_id, expires_at,
                advisory_only, overrides_governance, matched_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
            """,
            (
                incident_id,
                detection_event_id,
                m["ioc_id"],
                m["ioc_type"],
                m["ioc_value"],
                m["source"],
                float(m["confidence"]),
                m.get("description") or "",
                m.get("stix_id"),
                m.get("expires_at"),
                matched_at,
            ),
        )
    return matches


def get_persisted_incident_ioc_matches(
    conn: sqlite3.Connection,
    incident_id: str,
) -> List[Dict[str, Any]]:
    ensure_threat_intel_schema(conn)
    rows = conn.execute(
        """
        SELECT incident_id, detection_event_id, ioc_id, ioc_type, ioc_value,
               source, confidence, description, stix_id, expires_at,
               advisory_only, overrides_governance, matched_at
        FROM incident_threat_intel
        WHERE incident_id = ?
        ORDER BY matched_at DESC
        """,
        (incident_id,),
    ).fetchall()
    return [
        {
            "incident_id": r["incident_id"],
            "detection_event_id": r["detection_event_id"],
            "ioc_id": r["ioc_id"],
            "ioc_type": r["ioc_type"],
            "ioc_value": r["ioc_value"],
            "source": r["source"],
            "confidence": float(r["confidence"]),
            "description": r["description"],
            "stix_id": r["stix_id"],
            "expires_at": r["expires_at"],
            "advisory_only": True,
            "overrides_governance": False,
            "matched_at": r["matched_at"],
        }
        for r in rows
    ]
