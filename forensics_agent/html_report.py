"""Self-contained, offline HTML investigation report.

Zero external requests so it opens safely on air-gapped DFIR workstations. Every value
originating from log evidence is HTML-escaped to prevent script injection from hostile logs.
"""
from __future__ import annotations

import html
from collections import defaultdict
from pathlib import Path

from . import __version__
from .analysis import defang
from .detections import ORDER
from .tools import redact


def _esc(x) -> str:
    return html.escape(str(x or ""), quote=True)


def _tidy(ts: str) -> str:
    return str(ts or "").replace("T", " ").replace("Z", "").split(".")[0]


def _render_svg_graph(graph: dict) -> str:
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    if not nodes:
        return '<p class="muted">No graph edges generated from the current evidence.</p>'

    # Group nodes into 3 clean horizontal columns: entry/external -> hosts/internal -> exfil/c2
    cols: list[list[dict]] = [[], [], []]
    for n in nodes:
        roles = set(n.get("roles") or [])
        if "exfil_target" in roles or "c2" in roles:
            cols[2].append(n)
        elif n.get("kind") in ("external_ip", "entry_vector") and "entry" in roles:
            cols[0].append(n)
        elif n.get("kind") == "external_ip":
            cols[2].append(n)
        else:
            cols[1].append(n)

    col_x = [130, 460, 790]
    row_h = 74
    max_rows = max(len(c) for c in cols) or 1
    height = max(220, max_rows * row_h + 60)
    width = 940

    pos: dict[str, tuple[int, int]] = {}
    for ci, col in enumerate(cols):
        if not col:
            continue
        top = (height - (len(col) - 1) * row_h) / 2
        for ri, n in enumerate(col):
            pos[n["id"]] = (col_x[ci], int(top + ri * row_h))

    fill_map = {"high": "#3d1e24", "medium": "#3c2f18", "low": "#1b3140", "info": "#1f2937"}
    stroke_map = {"high": "#ef4444", "medium": "#f59e0b", "low": "#38bdf8", "info": "#64748b"}

    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" class="graph-svg" role="img" aria-label="Attack Graph">',
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#94a3b8"/></marker>'
        '<marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#f87171"/></marker></defs>',
    ]
    for e in edges:
        if e["src"] not in pos or e["dst"] not in pos:
            continue
        x1, y1 = pos[e["src"]]
        x2, y2 = pos[e["dst"]]
        hot = e["kind"] in ("exfiltration", "initial_access", "beaconing")
        color = "#f87171" if hot else "#94a3b8"
        marker = "url(#arrow-red)" if hot else "url(#arrow)"
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 - 6
        lbl = _esc(e.get("label", ""))[:26]
        parts.append(
            f'<line x1="{x1 + 78 if x2 > x1 else x1 - 78}" y1="{y1}" '
            f'x2="{x2 - 80 if x2 > x1 else x2 + 80}" y2="{y2}" '
            f'stroke="{color}" stroke-width="{"2" if hot else "1.4"}" marker-end="{marker}" opacity="0.88">'
            f'<title>{_esc(e["src"])} -&gt; {_esc(e["dst"])}: {_esc(e.get("label"))} ({_tidy(e.get("first"))})</title></line>'
            f'<text x="{mx:.0f}" y="{my:.0f}" text-anchor="middle" fill="#cbd5e1" font-size="10">{lbl}</text>'
        )
    for n in nodes:
        x, y = pos[n["id"]]
        sev = n.get("severity", "info")
        fill = fill_map.get(sev, "#1f2937")
        stroke = stroke_map.get(sev, "#64748b")
        lbl = _esc(n["id"])[:22]
        roles = _esc(", ".join(n.get("roles") or [n.get("kind", "")]))
        parts.append(
            f'<g><title>{_esc(n["id"])} | {roles} | findings: {_esc(", ".join(n.get("findings") or []))}</title>'
            f'<rect x="{x - 78}" y="{y - 22}" width="156" height="44" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>'
            f'<text x="{x}" y="{y - 2}" text-anchor="middle" fill="#f1f5f9" font-size="11.5" font-weight="600">{lbl}</text>'
            f'<text x="{x}" y="{y + 13}" text-anchor="middle" fill="#94a3b8" font-size="9.5">{roles[:24]}</text></g>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_html(case, store, analysis: dict, conclusions: dict | None = None) -> str:
    m = case.meta
    findings = analysis.get("findings", [])
    iocs = analysis.get("iocs", [])
    ex = analysis.get("exfiltration", {})
    graph = analysis.get("attack_graph") or {}
    host_scores = analysis.get("host_scores") or []
    gaps = analysis.get("gaps", [])
    beacons = analysis.get("beacons", [])
    travel = analysis.get("impossible_travel", [])

    high_n = sum(1 for f in findings if f["severity"] == "high")
    med_n = sum(1 for f in findings if f["severity"] == "medium")
    low_n = sum(1 for f in findings if f["severity"] == "low")
    hosts = sorted({h for f in findings for h in f["hosts"]})

    # Tactic matrix
    by_tactic: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        by_tactic[f["tactic"]].append(f)

    tactic_cards = []
    for tac in ORDER:
        items = by_tactic.get(tac)
        if not items:
            continue
        lis = "".join(
            f'<div class="tac-item sev-{_esc(x["severity"])}">'
            f'<strong>{_esc(x["technique"])}</strong> {_esc(x["title"])} '
            f'<span class="muted">({_esc(x["id"])})</span></div>'
            for x in items
        )
        tactic_cards.append(f'<div class="tac-col"><div class="tac-head">{_esc(tac)}</div>{lis}</div>')

    # Timeline rows (findings)
    tl_rows = []
    cited_ids: list[str] = []
    for f in findings:
        ev_ids = f["events"][:4]
        cited_ids.extend(ev_ids)
        host_attr = _esc(",".join(f["hosts"]))
        tl_rows.append(
            f'<tr class="tl-row" data-sev="{_esc(f["severity"])}" data-hosts="{host_attr}">'
            f'<td class="mono">{_esc(_tidy(f["first"]))}</td>'
            f'<td><span class="badge sev-{_esc(f["severity"])}">{_esc(f["severity"])}</span></td>'
            f'<td>{_esc(", ".join(f["hosts"]))}</td>'
            f'<td><strong>{_esc(f["id"])}</strong> {_esc(f["title"])}<div class="muted small">{_esc(redact(f["detail"])[:220])}</div></td>'
            f'<td class="mono small">{_esc(" ".join(ev_ids))}</td></tr>'
        )

    # Host risk bars
    host_rows = "".join(
        f'<div class="risk-row">'
        f'<div class="risk-name">{_esc(h["host"])} <span class="badge sev-{_esc("high" if h["level"] in ("critical","high") else h["level"])}">{_esc(h["level"])}</span></div>'
        f'<div class="risk-bar-wrap"><div class="risk-bar risk-{_esc(h["level"])}" style="width:{int(h["score"])}%"></div></div>'
        f'<div class="risk-score">{int(h["score"])}/100</div></div>'
        for h in host_scores
    ) or '<p class="muted">No host scores computed.</p>'

    # IOC rows
    ioc_rows = "".join(
        f'<tr><td>{_esc(r["type"].replace("_", " "))}</td>'
        f'<td class="mono">{_esc(defang(r["value"]) if r["type"] in ("ip", "url") else r["value"])}'
        f' <button class="copy-btn" data-val="{_esc(r["value"])}" onclick="copyIoc(this)">Copy</button></td>'
        f'<td><span class="badge sev-{_esc("high" if r["confidence"] == "high" else "medium" if r["confidence"] == "medium" else "low")}">{_esc(r["confidence"])}</span></td>'
        f'<td class="mono">{_esc(_tidy(r["first"]))}</td>'
        f'<td>{_esc(r["action"])}</td></tr>'
        for r in iocs
    )

    # Beacon / Impossible Travel rows
    beacon_html = ""
    if beacons:
        brows = "".join(
            f'<tr><td class="mono">{_esc(b["src_ip"])}</td><td class="mono">{_esc(defang(b["dst_ip"]))}</td>'
            f'<td>{b["count"]}</td><td>{b["mean_interval_s"]}s</td><td>{b["jitter_cv"]}</td>'
            f'<td class="mono small">{_esc(_tidy(b["first"]))} - {_esc(_tidy(b["last"]))}</td></tr>'
            for b in beacons
        )
        beacon_html = (
            '<h2>Beaconing Candidates</h2>'
            '<table><thead><tr><th>Source</th><th>Destination</th><th>Flows</th><th>Mean Interval</th><th>Jitter CV</th><th>Window</th></tr></thead>'
            f'<tbody>{brows}</tbody></table>'
        )

    travel_html = ""
    if travel:
        trows = "".join(
            f'<tr><td>{_esc(t["user"])}</td><td class="mono">{_esc(defang(t["first_ip"]))}</td>'
            f'<td class="mono">{_esc(defang(t["second_ip"]))}</td><td>{t["gap_minutes"]} min</td>'
            f'<td class="mono small">{_esc(" ".join(t["events"]))}</td></tr>'
            for t in travel
        )
        travel_html = (
            '<h2>Rapid External Login Changes</h2>'
            '<table><thead><tr><th>User</th><th>First IP</th><th>Second IP</th><th>Gap</th><th>Events</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )

    # Shortest paths
    path_items = "".join(
        "<li>" + " &rarr; ".join(
            f'<code>{_esc(s["src"])}</code> ({_esc(s["label"])})' for s in p["steps"]
        ) + f' &rarr; <code>{_esc(p["to"])}</code> <span class="muted">[{p["hops"]} hop(s)]</span></li>'
        for p in (graph.get("paths") or [])[:8]
    )
    paths_html = f'<ul class="clean-list">{path_items}</ul>' if path_items else '<p class="muted">No multi-hop attack paths resolved to impact/exfil nodes.</p>'

    # Cited events appendix
    ev_rows = []
    for eid in sorted(set(cited_ids)):
        e = store.get(eid)
        if not e:
            continue
        text = redact(e.raw if e.kind in ("linux", "esxi", "firewall", "web") else f"{e.code}; {e.user}; {e.message}")
        ev_rows.append(
            f'<tr><td class="mono">{_esc(eid)}</td><td class="mono">{_esc(_tidy(e.ts))}</td>'
            f'<td class="mono">{_esc(e.evidence)}#{e.record}</td><td class="mono small">{_esc(text[:360])}</td></tr>'
        )

    host_opts = "".join(f'<option value="{_esc(h)}">{_esc(h)}</option>' for h in hosts)
    gap_items = "".join(f"<li>{_esc(g)}</li>" for g in gaps) or "<li>No gaps detected by the tool.</li>"
    ai_note = (f"AI draft conclusions by {_esc(conclusions['model'])} (citation-checked)."
               if conclusions else "Generated deterministically by fixed rules (no AI model used).")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(m["case_id"])} — Forensic Investigation Report (DRAFT)</title>
<style>
  :root {{
    --bg: #0f172a; --panel: #1e293b; --line: #334155; --text: #f1f5f9;
    --muted: #94a3b8; --high: #ef4444; --med: #f59e0b; --low: #38bdf8; --accent: #6366f1;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 28px 20px 64px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline;
           border-bottom: 1px solid var(--line); padding-bottom: 14px; margin-bottom: 22px; }}
  h1 {{ margin: 0; font-size: 1.5rem; }}
  h2 {{ margin: 28px 0 12px; font-size: 1.15rem; border-bottom: 1px solid var(--line); padding-bottom: 6px; }}
  .draft-pill {{ background: #7f1d1d; color: #fecaca; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }}
  .kpi .num {{ font-size: 1.55rem; font-weight: 700; }}
  .kpi .lbl {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px; margin-bottom: 18px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .small {{ font-size: 0.82rem; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.74rem; font-weight: 600; text-transform: uppercase; }}
  .sev-high {{ background: rgba(239,68,68,.18); color: #fca5a5; border: 1px solid rgba(239,68,68,.4); }}
  .sev-medium {{ background: rgba(245,158,11,.18); color: #fcd34d; border: 1px solid rgba(245,158,11,.4); }}
  .sev-low {{ background: rgba(56,189,248,.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,.35); }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }}
  .filters input, .filters select {{ background: #0b1220; color: var(--text); border: 1px solid var(--line);
                                      border-radius: 6px; padding: 7px 10px; font-size: 0.88rem; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--panel); border-radius: 8px; overflow: hidden; margin-bottom: 16px; }}
  th, td {{ text-align: left; padding: 9px 11px; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 0.87rem; }}
  th {{ background: #162033; color: #cbd5e1; font-weight: 600; position: sticky; top: 0; }}
  .graph-svg {{ background: #0b1220; border: 1px solid var(--line); border-radius: 8px; }}
  .risk-row {{ display: grid; grid-template-columns: 210px 1fr 68px; gap: 12px; align-items: center; margin: 8px 0; }}
  .risk-bar-wrap {{ background: #0b1220; border-radius: 999px; height: 10px; overflow: hidden; }}
  .risk-bar {{ height: 100%; border-radius: 999px; }}
  .risk-critical {{ background: #dc2626; }} .risk-high {{ background: #ef4444; }}
  .risk-medium {{ background: #f59e0b; }} .risk-low {{ background: #38bdf8; }}
  .tac-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px; }}
  .tac-col {{ background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 10px; }}
  .tac-head {{ font-weight: 700; font-size: 0.82rem; color: #cbd5e1; margin-bottom: 8px; text-transform: uppercase; }}
  .tac-item {{ font-size: 0.8rem; padding: 6px 8px; border-radius: 6px; margin-bottom: 6px; }}
  .copy-btn {{ background: #334155; color: #f8fafc; border: 0; border-radius: 4px; padding: 2px 6px; font-size: 0.72rem; cursor: pointer; margin-left: 6px; }}
  .copy-btn:hover {{ background: var(--accent); }}
  ul.clean-list {{ padding-left: 20px; margin: 6px 0; }}
  code {{ background: #0b1220; padding: 1px 5px; border-radius: 4px; }}
  footer {{ margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--line); color: var(--muted); font-size: 0.82rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Forensic Investigation Report — {_esc(m["case_id"])}</h1>
      <div class="muted small">Customer: {_esc(m["customer"])} | Analyst: {_esc(m["analyst"])} | Opened: {_esc(_tidy(m["created"]))} UTC</div>
    </div>
    <span class="draft-pill">DRAFT — NOT FOR RELEASE</span>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="num">{analysis.get("event_count", 0)}</div><div class="lbl">Normalised Events</div></div>
    <div class="kpi"><div class="num" style="color:#fca5a5">{high_n}</div><div class="lbl">High Findings</div></div>
    <div class="kpi"><div class="num" style="color:#fcd34d">{med_n}</div><div class="lbl">Medium Findings</div></div>
    <div class="kpi"><div class="num" style="color:#7dd3fc">{low_n}</div><div class="lbl">Low Findings</div></div>
    <div class="kpi"><div class="num">{len(iocs)}</div><div class="lbl">IOCs</div></div>
    <div class="kpi"><div class="num" style="font-size:1.15rem">{_esc(ex.get("verdict", "undetermined"))}</div><div class="lbl">Exfiltration</div></div>
  </div>

  <h2>Attack Graph &amp; Shortest Cited Paths</h2>
  <div class="card">
    {_render_svg_graph(graph)}
    <h3 style="margin:14px 0 6px;font-size:0.95rem">Shortest Paths</h3>
    {paths_html}
  </div>

  <h2>Host Risk Scores</h2>
  <div class="card">{host_rows}</div>

  <h2>Timeline &amp; Findings</h2>
  <div class="filters">
    <input id="tlSearch" type="search" placeholder="Filter by text, rule, technique..." oninput="filterTimeline()">
    <select id="tlSev" onchange="filterTimeline()">
      <option value="">All severities</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    </select>
    <select id="tlHost" onchange="filterTimeline()">
      <option value="">All hosts</option>
      {host_opts}
    </select>
  </div>
  <table>
    <thead><tr><th>Time (UTC)</th><th>Severity</th><th>Hosts</th><th>Finding</th><th>Events</th></tr></thead>
    <tbody id="tlBody">{''.join(tl_rows)}</tbody>
  </table>

  {beacon_html}
  {travel_html}

  <h2>ATT&amp;CK Matrix Coverage</h2>
  <div class="tac-grid">{''.join(tactic_cards)}</div>

  <h2>Indicators of Compromise</h2>
  <table>
    <thead><tr><th>Type</th><th>Value (defanged)</th><th>Confidence</th><th>First Seen</th><th>Action</th></tr></thead>
    <tbody>{ioc_rows}</tbody>
  </table>

  <h2>Limitations &amp; Evidence Gaps</h2>
  <div class="card"><ul class="clean-list">{gap_items}</ul></div>

  <h2>Appendix: Cited Events</h2>
  <table>
    <thead><tr><th>Event</th><th>Time (UTC)</th><th>Source</th><th>Contents (redacted)</th></tr></thead>
    <tbody>{''.join(ev_rows)}</tbody>
  </table>

  <footer>Prepared offline with forensics-agent {__version__}. {ai_note} All times UTC.</footer>
</div>
<script>
function filterTimeline() {{
  const q = document.getElementById('tlSearch').value.toLowerCase();
  const sev = document.getElementById('tlSev').value;
  const host = document.getElementById('tlHost').value;
  document.querySelectorAll('#tlBody .tl-row').forEach(row => {{
    const okQ = !q || row.textContent.toLowerCase().includes(q);
    const okS = !sev || row.dataset.sev === sev;
    const okH = !host || row.dataset.hosts.split(',').includes(host);
    row.style.display = (okQ && okS && okH) ? '' : 'none';
  }});
}}
function copyIoc(btn) {{
  if (navigator.clipboard) {{
    navigator.clipboard.writeText(btn.dataset.val).then(() => {{
      const prev = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => btn.textContent = prev, 1000);
    }});
  }}
}}
</script>
</body>
</html>
"""


def write_html(case, store, analysis: dict, conclusions: dict | None = None) -> Path:
    out = case.out / "report.html"
    out.write_text(render_html(case, store, analysis, conclusions))
    return out
