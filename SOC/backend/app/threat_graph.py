"""
Evidence-Backed Threat Graph (W19).

Uses NetworkX when available (with deterministic pure-Python fallback) to
construct incident-level and cross-incident entity relationship graphs.

Entity Types:
  endpoint, user, process, ip, domain, incident, detection_event,
  mitre_technique, ioc

Safety Guarantees:
- Explicitly separates `observed` facts from `inferred` relationships.
- Never fabricates unsupported edges; every edge carries `evidence_ref`.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

try:
    import networkx as nx  # type: ignore
    _HAS_NETWORKX = True
except ImportError:
    nx = None
    _HAS_NETWORKX = False


def _node_id(kind: str, value: str) -> str:
    return f"{kind}:{str(value).strip().lower()}"


def build_incident_threat_graph(
    conn: sqlite3.Connection,
    incident_id: str,
) -> Dict[str, Any]:
    """Builds a deterministic, evidence-backed threat graph for an incident."""
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def add_node(kind: str, value: str, label: Optional[str] = None, attrs: Optional[Dict[str, Any]] = None) -> str:
        clean = str(value or "").strip()
        if not clean:
            return ""
        nid = _node_id(kind, clean)
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "type": kind,
                "value": clean,
                "label": label or clean,
                **(attrs or {}),
            }
        return nid

    def add_edge(src: str, dst: str, relation: str, *, edge_kind: str = "observed", evidence_ref: str = "") -> None:
        if not src or not dst or src == dst:
            return
        key = (src, dst, relation)
        if key not in edges:
            edges[key] = {
                "source": src,
                "target": dst,
                "relation": relation,
                "edge_kind": edge_kind,
                "evidence_ref": evidence_ref,
            }

    inc_node = add_node("incident", incident_id, label=f"Incident {incident_id[:8]}")

    rows = conn.execute(
        """
        SELECT e.*
        FROM incident_evidence ie
        JOIN events e ON ie.detection_event_id = e.detection_event_id
        WHERE ie.incident_id = ?
        """,
        (incident_id,),
    ).fetchall()

    parsed_rows = []
    for raw_r in rows:
        rd = dict(raw_r)
        data = json.loads(rd["data"]) if isinstance(rd.get("data"), str) else (rd.get("data") or {})
        ev_ts = rd.get("timestamp") or data.get("timestamp") or rd.get("ingested_at") or ""
        parsed_rows.append((str(ev_ts), rd, data))
    parsed_rows.sort(key=lambda item: item[0])

    prev_ev_node = ""
    for ev_ts, rd, data in parsed_rows:
        ev_id = str(rd["detection_event_id"])
        inner = data.get("evidence") if isinstance(data.get("evidence"), dict) else {}
        det_type = rd.get("detection_type") or data.get("detection_type")
        sev = rd.get("severity") or data.get("severity")

        ev_node = add_node(
            "detection_event",
            ev_id,
            label=str(det_type or ev_id[:8]),
            attrs={"severity": sev, "timestamp": ev_ts},
        )
        add_edge(ev_node, inc_node, "BELONGS_TO", edge_kind="observed", evidence_ref=ev_id)
        if prev_ev_node:
            add_edge(prev_ev_node, ev_node, "PRECEDES_TEMPORALLY", edge_kind="inferred", evidence_ref=f"{prev_ev_node}->{ev_id}")
        prev_ev_node = ev_node

        host_label = str(rd.get("hostname") or data.get("hostname") or rd.get("agent_id") or "").strip()
        agent_val = rd.get("agent_id") or data.get("agent_id")
        if host_label:
            ep_node = add_node("endpoint", agent_val or host_label, label=host_label)
            add_edge(ep_node, ev_node, "OBSERVED_ON", edge_kind="observed", evidence_ref=ev_id)

        user = data.get("username") or inner.get("username") or inner.get("target_user")
        if user:
            u_node = add_node("user", str(user))
            add_edge(u_node, ev_node, "INVOLVED_USER", edge_kind="observed", evidence_ref=ev_id)

        src_ip = data.get("source_ip") or inner.get("source_ip")
        if src_ip:
            ip_node = add_node("ip", str(src_ip))
            add_edge(ip_node, ev_node, "SOURCE_IP", edge_kind="observed", evidence_ref=ev_id)

        proc_name = inner.get("process_name") or inner.get("image")
        if proc_name:
            p_node = add_node("process", str(proc_name))
            add_edge(p_node, ev_node, "EXECUTED_PROCESS", edge_kind="observed", evidence_ref=ev_id)
            parent = inner.get("parent_process_name") or inner.get("parent_image")
            if parent:
                par_node = add_node("process", str(parent))
                add_edge(par_node, p_node, "SPAWNED", edge_kind="observed", evidence_ref=ev_id)

        domain = inner.get("domain") or inner.get("query_name") or inner.get("dns_query")
        if domain:
            d_node = add_node("domain", str(domain))
            add_edge(ev_node, d_node, "QUERIED_DOMAIN", edge_kind="observed", evidence_ref=ev_id)

    # MITRE techniques
    try:
        mitre_rows = conn.execute(
            "SELECT technique_id, technique_name, tactic FROM threat_context WHERE incident_id = ?",
            (incident_id,),
        ).fetchall()
        for mr in mitre_rows:
            m_node = add_node(
                "mitre_technique",
                str(mr["technique_id"]),
                label=f"{mr['technique_id']} ({mr['technique_name']})",
                attrs={"tactic": mr["tactic"]},
            )
            add_edge(inc_node, m_node, "MAPPED_TO_TECHNIQUE", edge_kind="inferred", evidence_ref=f"mitre:{mr['technique_id']}")
    except sqlite3.Error:
        pass

    # Threat Intel IOC matches (W16)
    try:
        ti_rows = conn.execute(
            "SELECT detection_event_id, ioc_id, ioc_type, ioc_value, source, confidence FROM incident_threat_intel WHERE incident_id = ?",
            (incident_id,),
        ).fetchall()
        for tr in ti_rows:
            i_node = add_node(
                "ioc",
                f"{tr['ioc_type']}:{tr['ioc_value']}",
                label=f"{tr['ioc_type'].upper()} {tr['ioc_value']}",
                attrs={"source": tr["source"], "confidence": float(tr["confidence"])},
            )
            ev_ref = _node_id("detection_event", str(tr["detection_event_id"]))
            add_edge(ev_ref, i_node, "MATCHED_IOC", edge_kind="inferred", evidence_ref=str(tr["ioc_id"]))
    except sqlite3.Error:
        pass

    node_list = list(nodes.values())
    edge_list = list(edges.values())
    if _HAS_NETWORKX:
        g = nx.DiGraph()
        for n in node_list:
            g.add_node(n["id"], **n)
        for e in edge_list:
            g.add_edge(e["source"], e["target"], **e)
        backend_engine = "networkx"
        connected_components = nx.number_weakly_connected_components(g) if len(g) > 0 else 0
    else:
        backend_engine = "stdlib_fallback"
        connected_components = 1 if node_list else 0

    return {
        "incident_id": incident_id,
        "engine": backend_engine,
        "nodes": node_list,
        "edges": edge_list,
        "stats": {
            "node_count": len(node_list),
            "edge_count": len(edge_list),
            "observed_edges": sum(1 for e in edge_list if e["edge_kind"] == "observed"),
            "inferred_edges": sum(1 for e in edge_list if e["edge_kind"] == "inferred"),
            "weakly_connected_components": connected_components,
        },
        "advisory_only": True,
    }


def build_global_threat_graph_summary(conn: sqlite3.Connection, limit: int = 25) -> Dict[str, Any]:
    rows = conn.execute(
        "SELECT incident_id FROM incidents ORDER BY created_at DESC LIMIT ?",
        (max(1, min(int(limit), 100)),),
    ).fetchall()
    total_nodes = set()
    total_edges = 0
    incidents_covered = 0
    for r in rows:
        g = build_incident_threat_graph(conn, str(r["incident_id"]))
        incidents_covered += 1
        for n in g["nodes"]:
            total_nodes.add(n["id"])
        total_edges += g["stats"]["edge_count"]
    return {
        "engine": "networkx" if _HAS_NETWORKX else "stdlib_fallback",
        "incidents_covered": incidents_covered,
        "unique_node_count": len(total_nodes),
        "total_edge_count": total_edges,
        "advisory_only": True,
    }
