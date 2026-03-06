"""Attack graph construction, shortest cited paths, host risk scores, and Mermaid export.

Every node and edge is anchored to real normalised events or rule findings so an
analyst can verify each hop back to the source log record.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque

from .detections import Finding
from .net import is_external, known_good
from .parsers import Event

SEVERITY_WEIGHT = {"high": 10, "medium": 4, "low": 1}


def _safe_id(label: str) -> str:
    return "n_" + re.sub(r"[^A-Za-z0-9_]", "_", label)


def _safe_label(label: str) -> str:
    return str(label).replace('"', "'").replace("<", "&lt;").replace(">", "&gt;")


def build_attack_graph(events: list[Event], findings: list[Finding], entry_points: list[dict],
                       exfil: dict, case) -> dict:
    """Construct a directed graph connecting entry sources, hosts, and exfil targets."""
    nodes: dict[str, dict] = {}
    edges_map: dict[tuple[str, str, str], dict] = {}
    by_id = {e.id: e for e in events}

    def add_node(nid: str, kind: str, **meta):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "kind": kind, "severity": "info", "findings": [], "roles": []}
        n = nodes[nid]
        for k, v in meta.items():
            if k == "role" and v not in n["roles"]:
                n["roles"].append(v)
            elif k == "finding" and v not in n["findings"]:
                n["findings"].append(v)
            elif k == "severity":
                rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
                if rank.get(v, 0) > rank.get(n["severity"], 0):
                    n["severity"] = v

    def add_edge(src: str, dst: str, kind: str, ts: str, event_ids: list[str], label: str = ""):
        if src == dst or not src or not dst:
            return
        key = (src, dst, kind)
        edge = edges_map.get(key)
        if not edge:
            edge = {"src": src, "dst": dst, "kind": kind, "label": label or kind.replace("_", " "),
                    "first": ts, "last": ts, "count": 0, "events": []}
            edges_map[key] = edge
        edge["first"] = min(edge["first"], ts)
        edge["last"] = max(edge["last"], ts)
        edge["count"] += 1
        for eid in event_ids:
            if eid not in edge["events"] and len(edge["events"]) < 5:
                edge["events"].append(eid)

    # Mark hosts involved in findings
    impact_hosts = set()
    for f in findings:
        for h in f.hosts:
            add_node(h, "host", severity=f.severity, finding=f.id)
            if f.tactic == "Impact":
                add_node(h, "host", role="impact")
                impact_hosts.add(h)

    # Entry points -> initial host edges (high/medium confidence only to keep noise out of the graph)
    entry_sources = []
    relevant_eps = [ep for ep in entry_points if ep.get("confidence") in ("high", "medium")][:5]
    if not relevant_eps and entry_points:
        relevant_eps = entry_points[:1]
    for ep in relevant_eps:
        src = ep["src_ip"] or f"webshell:{ep['host']}"
        add_node(src, "external_ip" if ep["src_ip"] else "entry_vector", role="entry", severity=ep["confidence"])
        add_node(ep["host"], "host", role="entry_host")
        lbl = f"login ({ep['user']})" if ep["user"] else ep["how"]
        add_edge(src, ep["host"], "initial_access", ep["time"], ep["events"][:3], label=lbl)
        entry_sources.append((src, ep["host"], ep["time"]))

    # Lateral movement edges (from findings + internal host IP resolution)
    ip_to_host: dict[str, str] = {}
    for f in findings:
        if f.rule.startswith("lateral-"):
            for eid in f.events:
                e = by_id.get(eid)
                if not e or not e.src_ip or is_external(e.src_ip, case):
                    continue
                src_node = ip_to_host.get(e.src_ip, e.src_ip)
                add_node(src_node, "host" if src_node in ip_to_host.values() else "internal_ip", severity="medium")
                add_node(e.host, "host", role="lateral_target", severity="medium")
                add_edge(src_node, e.host, "lateral_movement", e.ts, [e.id],
                         label=f"{f.technique} ({e.user})" if e.user else f.technique)
        elif f.rule == "beaconing":
            for eid in f.events[:1]:
                e = by_id.get(eid)
                if e and e.src_ip and e.dst_ip:
                    add_node(e.src_ip, "internal_ip", severity="medium", finding=f.id)
                    add_node(e.dst_ip, "external_ip", role="c2", severity="medium")
                    add_edge(e.src_ip, e.dst_ip, "beaconing", f.first, f.events[:3], label="beacon C2")

    # External attacker access to cloud hosts
    bad_ips = {ep["src_ip"] for ep in entry_points if ep.get("src_ip")}
    for f in findings:
        if f.severity != "high":
            continue
        for eid in f.events:
            e = by_id.get(eid)
            if e and e.src_ip and is_external(e.src_ip, case) and not known_good(e.src_ip, case):
                if e.src_ip in bad_ips or e.kind in ("aws", "gcp", "azure", "m365"):
                    add_node(e.src_ip, "external_ip", severity="high")
                    add_node(e.host, "host", severity="high")
                    add_edge(e.src_ip, e.host, "cloud_access" if e.kind in ("aws", "gcp", "azure", "m365") else "external_access",
                             e.ts, [e.id], label=e.code or e.type)

    # Exfiltration edges
    exfil_targets = set()
    for t in exfil.get("transfers", []):
        src = t["from"]
        dst = t["to"]
        add_node(src, "cloud_source" if src.startswith("s3://") else "internal_ip", role="exfil_source", severity="high")
        add_node(dst, "external_ip", role="exfil_target", severity="high")
        add_edge(src, dst, "exfiltration", t["first"], t["events"][:3], label=f"exfil {t['size']}")
        exfil_targets.add(dst)

    edges = sorted(edges_map.values(), key=lambda x: (x["first"], x["src"], x["dst"]))

    # Adjacency list for path finding and blast radius
    adj: dict[str, list[dict]] = defaultdict(list)
    for edge in edges:
        adj[edge["src"]].append(edge)

    # Shortest cited paths from entry nodes to impact / exfil targets
    goals = impact_hosts | exfil_targets
    paths = []
    seen_paths = set()
    for start, _, _ in entry_sources:
        q = deque([(start, [])])
        visited = {start}
        while q:
            cur, trail = q.popleft()
            if cur in goals and trail:
                sig = (start, cur, tuple(e["dst"] for e in trail))
                if sig not in seen_paths:
                    seen_paths.add(sig)
                    paths.append({
                        "from": start,
                        "to": cur,
                        "goal_roles": nodes[cur]["roles"],
                        "hops": len(trail),
                        "steps": [{"src": e["src"], "dst": e["dst"], "kind": e["kind"],
                                   "label": e["label"], "time": e["first"], "events": e["events"][:2]}
                                  for e in trail],
                    })
                continue
            if len(trail) >= 6:
                continue
            for edge in adj.get(cur, []):
                nxt = edge["dst"]
                if nxt not in visited:
                    visited.add(nxt)
                    q.append((nxt, [*trail, edge]))

    # Blast radius per entry source
    blast_radius = {}
    for start, _, _ in entry_sources:
        seen = {start}
        stack = [start]
        while stack:
            cur = stack.pop()
            for edge in adj.get(cur, []):
                if edge["dst"] not in seen:
                    seen.add(edge["dst"])
                    stack.append(edge["dst"])
        reached = sorted(n for n in seen if n != start)
        blast_radius[start] = {"count": len(reached), "nodes": reached}

    # Per-host risk scoring
    host_scores = _score_hosts(findings, nodes, edges)

    return {
        "nodes": sorted(nodes.values(), key=lambda n: (n["kind"], n["id"])),
        "edges": edges,
        "paths": sorted(paths, key=lambda p: (p["hops"], p["from"], p["to"])),
        "blast_radius": blast_radius,
        "host_scores": host_scores,
    }


def _score_hosts(findings: list[Finding], nodes: dict[str, dict], edges: list[dict]) -> list[dict]:
    """Compute a transparent 0-100 risk score for each host seen in findings or graph roles."""
    by_host: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        for h in f.hosts:
            by_host[h].append(f)

    out_degree = defaultdict(int)
    for e in edges:
        out_degree[e["src"]] += 1

    scores = []
    for host, fs in by_host.items():
        tactics = sorted({f.tactic for f in fs})
        sev_pts = sum(SEVERITY_WEIGHT.get(f.severity, 1) for f in fs)
        tactic_bonus = len(tactics) * 5
        roles = nodes.get(host, {}).get("roles", [])
        role_bonus = (15 if "impact" in roles else 0) + (10 if "entry_host" in roles else 0) + (10 if "exfil_source" in roles else 0)
        fanout_bonus = min(out_degree.get(host, 0) * 3, 12)
        raw = sev_pts + tactic_bonus + role_bonus + fanout_bonus
        score = min(100, raw)
        level = "critical" if score >= 70 else "high" if score >= 45 else "medium" if score >= 20 else "low"
        reasons = [
            f"{sum(1 for f in fs if f.severity == 'high')} high / {sum(1 for f in fs if f.severity == 'medium')} medium findings",
            f"{len(tactics)} ATT&CK tactic(s): {', '.join(tactics[:5])}",
        ]
        if roles:
            reasons.append(f"roles: {', '.join(roles)}")
        scores.append({
            "host": host,
            "score": score,
            "level": level,
            "findings_count": len(fs),
            "tactics": tactics,
            "roles": roles,
            "reasons": reasons,
        })
    return sorted(scores, key=lambda s: (-s["score"], s["host"]))


def to_mermaid(graph: dict) -> str:
    """Render the attack graph as a Mermaid flowchart."""
    lines = ["flowchart LR"]
    for n in graph.get("nodes", []):
        nid = _safe_id(n["id"])
        lbl = _safe_label(n["id"])
        if n["kind"] == "external_ip":
            lines.append(f'    {nid}(["{lbl}"])')
        elif n["kind"] == "cloud_source":
            lines.append(f'    {nid}[("{lbl}")]')
        else:
            lines.append(f'    {nid}["{lbl}"]')
    for e in graph.get("edges", []):
        src = _safe_id(e["src"])
        dst = _safe_id(e["dst"])
        lbl = _safe_label(e["label"])[:40]
        arrow = "==>" if e["kind"] in ("exfiltration", "initial_access") else "-->"
        lines.append(f'    {src} {arrow}|"{lbl}"| {dst}')
    return "\n".join(lines) + "\n"
