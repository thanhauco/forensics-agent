"""Investigation report, as Markdown and Word. Always a draft until an analyst signs it."""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import __version__
from .analysis import defang
from .detections import ORDER
from .tools import redact

RECOMMEND = [
    ({"guessing-success", "guessing"}, "Require multi-factor authentication on all remote access, and lock accounts after repeated failures."),
    ({"account-created", "cloud-user", "priv-group"}, "Disable accounts created during the incident window and review everything they did."),
    ({"cloud-key", "storage-keys"}, "Deactivate cloud access keys created or listed by the affected accounts, and rotate the rest."),
    ({"lsass-dump", "ntds-dump", "kerberoast"}, "Treat all credentials used on the affected hosts as stolen. Reset them, including krbtgt twice if a domain controller was reached."),
    ({"cloud-log-off", "cloud-log-off-denied", "log-cleared", "unix-log-wipe"}, "Turn logging back on and send logs to storage that administrators cannot alter."),
    ({"defender-off", "defender-event"}, "Restore endpoint protection and enable tamper protection before reconnecting hosts."),
    ({"esxi-vm-kill", "esxi-vmfs-exec", "ssh-enabled"}, "Isolate ESXi management interfaces, turn SSH off, and rebuild affected hosts from known-good media."),
    ({"shadow-delete", "esxi-snapshot-delete", "cloud-backup-del"}, "Check offline and off-site backups for integrity before any restore, and keep them disconnected until containment is confirmed."),
    ({"ssh-key"}, "Remove unrecognised SSH keys from every Linux host, not only the ones listed here."),
    ({"rmm-tool"}, "Remove remote access tools that IT did not install."),
]


def _tidy(x):
    """2026-11-14T02:41:12.000Z -> 2026-11-14 02:41:12, everywhere in a block."""
    if isinstance(x, (list, tuple)):
        return type(x)(_tidy(i) for i in x)
    return re.sub(r"(\d{4}-\d\d-\d\d)T(\d\d:\d\d(?::\d\d)?)(?:\.\d+)?Z", r"\1 \2", x) if isinstance(x, str) else x


def _auto(analysis) -> dict:
    """Plain statements from the rule-based analysis, used when no investigator has run."""
    entry, ex = analysis["entry_points"], analysis["exfiltration"]
    serious = [f for f in analysis["findings"] if f["severity"] == "high"]
    if entry:
        e = entry[0]
        via = f"An external login to {e['host']} as {e['user']} from {e['src_ip']}" if e["how"] == "external login" \
            else f"A script placed on the web server {e['host']}"
        ep = {"statement": f"{via} at {e['time']} is the best-supported entry point. "
                           f"Why: {'; '.join(e['why'])}.", "confidence": e["confidence"], "events": e["events"]}
    else:
        ep = {"statement": "The entry point could not be determined from the evidence supplied.",
              "confidence": "low", "events": []}
    likely = [t for t in ex["transfers"] if t["rating"] == "likely"]
    if ex["transfers"]:
        t = " ".join(f"{t['size']} went from {t['from']} to {t['to']} between {t['first']} and {t['last']} ({t['rating']} exfiltration)."
                     for t in ex["transfers"])
        xs = {"statement": f"{t} The logs show volume, not contents.", "confidence": "medium" if likely else "low",
              "events": [i for t in ex["transfers"] for i in t["events"][:2]]}
    else:
        xs = {"statement": {"possible": "Transfer tools were found, but no large outbound transfer was seen in the logs supplied.",
                            "no evidence found": f"No single destination received more than {ex['threshold']} in the firewall logs supplied.",
                            }.get(ex["verdict"], "Exfiltration could not be assessed: no firewall or flow logs were supplied."),
              "confidence": "low", "events": []}
    impact = [f for f in serious if f["tactic"] == "Impact"]
    return {"entry_point": ep, "exfiltration": xs, "impact_events": list(dict.fromkeys(f["events"][0] for f in impact))[:4],
            "impact": (f"{len({h for f in impact for h in f['hosts']})} host(s) show ransomware impact activity, starting at "
                       f"{min(f['first'] for f in impact)}: {', '.join(sorted({h for f in impact for h in f['hosts']}))}.")
            if impact else "No encryption or recovery-inhibiting activity was seen in the evidence supplied."}


def build(case, store, analysis, conclusions=None) -> list[tuple]:
    m, auto, c = case.meta, _auto(analysis), conclusions
    b: list[tuple] = []
    cited: list[str] = []

    def claim(label, x):
        cited.extend(x["events"][:6])
        b.append(("claim", label, defang_ips(x["statement"]), x.get("confidence", ""), x["events"][:6]))

    ips = {t["to"] for t in analysis["exfiltration"]["transfers"]} | {e["src_ip"] for e in analysis["entry_points"]} \
        | {r["value"] for r in analysis["iocs"] if r["type"] == "ip"}

    def defang_ips(s):
        for ip in sorted((i for i in ips if i), key=len, reverse=True):
            s = s.replace(ip, defang(ip))
        return s

    b += [("title", "Forensic Investigation Report"),
          ("para", "DRAFT. Not for release until reviewed and signed by the responsible analyst."),
          ("table", ["Case", "Customer", "Analyst", "Opened"], [[m["case_id"], m["customer"], m["analyst"], m["created"]]]),
          ("h1", "Summary")]
    if c:
        claim("Overview", c["summary"])
    claim("How the attacker got in", (c or auto)["entry_point"])
    if c:
        claim("Root cause", c["root_cause"])
    claim("Data taken", (c or auto)["exfiltration"])
    b.append(("claim", "Impact", auto["impact"], "", auto["impact_events"]))
    cited += auto["impact_events"]
    if not c:
        b.append(("para", "These statements come from fixed rules. An analyst still needs to establish the root cause."))

    b.append(("h1", "Timeline"))
    b.append(("para", "All times are UTC."))
    if c:
        rows = [[n["time"], defang_ips(n["statement"]), " ".join(n["events"][:3])] for n in sorted(c["narrative"], key=lambda n: n["time"])]
        cited += [i for n in c["narrative"] for i in n["events"][:3]]
        b.append(("table", ["Time", "What happened", "Events"], rows))
        b.append(("h2", "Rule hits in time order"))
    rows = []
    for f in analysis["findings"]:
        if f["severity"] == "low":
            continue
        ids = [f["events"][0]] if len(f["events"]) == 1 else [f["events"][0], f["events"][-1]]
        cited += ids
        rows.append([f["first"], ", ".join(f["hosts"]), f"{f['id']} {f['title']}. {defang_ips(redact(f['detail']))[:160]}".strip(), " ".join(ids)])
    b.append(("table", ["Time", "Host", "What happened", "Events"], rows))

    b.append(("h1", "Entry point"))
    if analysis["entry_points"]:
        b.append(("para", "Candidates ranked by a fixed score. The reasons are listed so they can be challenged."))
        b.append(("table", ["Score", "Time", "Host", "Account", "From", "Reasons"],
                  [[str(e["score"]), e["time"], e["host"], e["user"], defang(e["src_ip"]), "; ".join(e["why"])] for e in analysis["entry_points"][:5]]))
    else:
        b.append(("para", "No external login or web shell in the evidence explains the later activity."))
    if c and c["alternatives"]:
        b += [("h2", "Other explanations considered"), ("list", [defang_ips(x) for x in c["alternatives"]])]

    ex = analysis["exfiltration"]
    b += [("h1", "Data exposure"), ("para", f"Overall: {ex['verdict']}. Transfers over {ex['threshold']} to one external address are listed.")]
    if ex["transfers"]:
        b.append(("table", ["From", "To", "Volume", "First", "Last", "Rating"],
                  [[t["from"], defang(t["to"]), t["size"], t["first"], t["last"], t["rating"]] for t in ex["transfers"]]))
    if ex["excluded"]:
        b += [("para", "Large transfers left out because the customer confirmed the destination:"),
              ("list", [f"{t['size']} from {t['from']} to {t['to']}: {t['reason']}" for t in ex["excluded"]])]
    b.append(("para", "Volume alone does not show which files left. To identify them, examine the source hosts for file access, archive and transfer tool artefacts."))

    b.append(("h1", "Attacker techniques"))
    seen = {}
    for f in analysis["findings"]:
        if f["rule"] != "guessing":
            seen.setdefault((f["tactic"], f["technique"], f["title"]), []).append(f)
    b.append(("table", ["Tactic", "Technique", "Seen as", "Hosts", "Findings"],
              [[t, k, title, ", ".join(sorted({h for f in fs for h in f["hosts"]})), " ".join(f["id"] for f in fs)]
               for (t, k, title), fs in sorted(seen.items(), key=lambda x: ORDER.index(x[0][0]))]))

    if analysis.get("host_scores"):
        b += [("h1", "Host risk summary"),
              ("table", ["Host", "Score", "Level", "Tactics", "Roles"],
               [[h["host"], f"{h['score']}/100", h["level"], ", ".join(h["tactics"][:4]), ", ".join(h["roles"])]
                for h in analysis["host_scores"]])]

    if analysis.get("beacons"):
        b += [("h1", "Beaconing candidates"),
              ("para", "Periodic outbound connections to non-known-good external addresses (possible C2)."),
              ("table", ["From", "To", "Flows", "Interval", "Jitter CV", "First"],
               [[x["src_ip"], defang(x["dst_ip"]), str(x["count"]), f"{x['mean_interval_s']}s",
                 str(x["jitter_cv"]), x["first"]] for x in analysis["beacons"]])]

    graph = analysis.get("attack_graph") or {}
    if graph.get("paths"):
        b += [("h1", "Attack paths"),
              ("para", "Shortest cited paths connecting entry candidates to impact or exfiltration nodes."),
              ("list", [" -> ".join(f"{s['src']} ({s['label']})" for s in p["steps"]) + f" -> {p['to']}"
                        for p in graph["paths"][:6]])]

    b += [("h1", "Indicators of compromise"),
          ("para", "Defanged here. Machine-readable copies are in iocs.csv and iocs.stix.json. Check each address for shared hosting before blocking it."),
          ("table", ["Type", "Value", "Confidence", "First seen", "Action"],
           [[r["type"].replace("_", " "), defang(r["value"]) if r["type"] in ("ip", "url") else r["value"], r["confidence"], r["first"], r["action"]] for r in analysis["iocs"]])]

    rules = {f["rule"] for f in analysis["findings"]}
    recs = [defang_ips(x) for x in c["recommendations"]] if c else [t for k, t in RECOMMEND if k & rules]
    b += [("h1", "Recommended actions"), ("list", recs or ["None generated."]),
          ("h1", "Limits of this investigation"), ("list", [defang_ips(g) for g in analysis["gaps"]] or ["No gaps detected by the tool. The analyst should confirm."])]
    if c and c["open_questions"]:
        b += [("h2", "Open questions"), ("list", [defang_ips(x) for x in c["open_questions"]])]

    b += [("h1", "Appendix A: evidence"),
          ("table", ["ID", "File", "Kind", "Host", "Added", "SHA-256"],
           [[e["id"], e["name"], e["kind"], e["host"], e["added"], e["sha256"]] for e in m["evidence"]]),
          ("h1", "Appendix B: cited events"),
          ("para", "Contents of each event cited above. Credentials are masked. Look up the source and record number for the unaltered original.")]
    b = [_tidy(x) for x in b]
    rows = []
    for i in sorted({i for i in cited}, key=lambda i: (store.get(i).ts, i)):
        e = store.get(i)
        text = redact(e.raw if e.kind in ("linux", "esxi", "firewall") else
                      f"{'Event ID ' if e.kind == 'windows' else ''}{e.code}; user {e.user or '-'}"
                      f"{'; from ' + e.src_ip if e.src_ip else ''}; {e.message}")
        rows.append([i, _tidy(e.ts), f"{e.evidence} record {e.record}", text[:400] + ("..." if len(text) > 400 else "")])
    b.append(("table", ["Event", "Time", "Source", "Contents"], rows))
    method = f"Prepared with forensics-agent {__version__}." + (f" Conclusions drafted by {c['model']} and checked against the cited events by rule." if c else " No AI model was used.")
    b += [("h1", "Sign-off"), ("para", method), ("table", ["Reviewed by", "Signature", "Date"], [["", "", ""]])]
    return b


def _md_cell(s) -> str:
    return str(s).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("\n", " ")


def to_markdown(blocks) -> str:
    out = []
    for kind, *a in blocks:
        if kind in ("title", "h1", "h2"):
            out.append({"title": "# ", "h1": "## ", "h2": "### "}[kind] + a[0])
        elif kind == "para":
            out.append(_md_cell(a[0]).replace("\\|", "|"))
        elif kind == "claim":
            label, text, conf, ids = a
            tail = " ".join(x for x in (f"*Confidence: {conf}.*" if conf else "", f"`{' '.join(ids)}`" if ids else "") if x)
            out.append(f"**{label}.** {_md_cell(text)}" + (f" {tail}" if tail else ""))
        elif kind == "list":
            out.append("\n".join(f"- {_md_cell(x)}" for x in a[0]))
        elif kind == "table":
            head, rows = a
            out.append("\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
                                 + ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows]))
    return "\n\n".join(out) + "\n"


WIDTHS = {  # share of page width, by header
    ("Time", "Host", "What happened", "Events"): (20, 12, 52, 16), ("Time", "What happened", "Events"): (20, 62, 18),
    ("Score", "Time", "Host", "Account", "From", "Reasons"): (7, 17, 12, 14, 15, 35),
    ("ID", "File", "Kind", "Host", "Added", "SHA-256"): (7, 21, 12, 12, 16, 32),
    ("Event", "Time", "Source", "Contents"): (13, 15, 12, 60),
    ("Type", "Value", "Confidence", "First seen", "Action"): (12, 33, 11, 17, 27),
    ("Tactic", "Technique", "Seen as", "Hosts", "Findings"): (18, 13, 34, 22, 13)}


def to_docx(blocks, path: Path, footer: str) -> None:
    from docx import Document
    from docx.enum.section import WD_ORIENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Inches, Pt, RGBColor
    doc = Document()
    s = doc.sections[0]
    s.orientation, s.page_width, s.page_height = WD_ORIENT.LANDSCAPE, Inches(11), Inches(8.5)
    s.left_margin = s.right_margin = Inches(0.8)
    s.top_margin = s.bottom_margin = Inches(0.8)
    doc.styles["Normal"].font.name, doc.styles["Normal"].font.size = "Calibri", Pt(11)
    for n in ("Title", "Heading 1", "Heading 2"):
        st = doc.styles[n]
        st.font.name, st.font.color.rgb = "Calibri", RGBColor(0x1F, 0x2A, 0x44)
        if (rf := st.element.rPr.rFonts) is not None:
            for k in list(rf.attrib):
                if "Theme" in k:
                    del rf.attrib[k]
    s.footer.paragraphs[0].text = footer

    def clean(x):  # Word rejects control characters, which do turn up in logs
        return "".join(ch if ch >= " " or ch in "\n\t" else "\ufffd" for ch in str(x))

    for n, (kind, *a) in enumerate(blocks):
        if kind == "title":
            doc.add_heading(a[0], 0)
        elif kind in ("h1", "h2"):
            doc.add_heading(a[0], int(kind[1]))
        elif kind == "para":
            p = doc.add_paragraph(clean(a[0]))
            p.paragraph_format.keep_with_next = blocks[n + 1:n + 2] != [] and blocks[n + 1][0] in ("table", "list")
        elif kind == "claim":
            label, text, conf, ids = a
            p = doc.add_paragraph()
            p.add_run(label + ". ").bold = True
            p.add_run(clean(text))
            if conf:
                p.add_run(f" Confidence: {conf}.").italic = True
            if ids:
                r = p.add_run("  " + " ".join(ids))
                r.font.size, r.font.color.rgb = Pt(8.5), RGBColor(0x59, 0x59, 0x59)
        elif kind == "list":
            for x in a[0]:
                doc.add_paragraph(clean(x), style="List Bullet")
        elif kind == "table":
            head, rows = a
            t = doc.add_table(rows=1, cols=len(head))
            t.style, t.autofit = "Table Grid", False
            w = WIDTHS.get(tuple(head), (100 / len(head),) * len(head))
            for i, col in enumerate(t.columns):
                col.width = Inches(9.4 * w[i] / 100)
            for i, h in enumerate(head):
                cell = t.rows[0].cells[i]
                cell.text = ""
                cell.paragraphs[0].add_run(h).bold = True
                shade = OxmlElement("w:shd")
                shade.set(qn("w:val"), "clear")
                shade.set(qn("w:fill"), "E4E8F0")
                cell._tc.get_or_add_tcPr().append(shade)
            rep = OxmlElement("w:tblHeader")
            t.rows[0]._tr.get_or_add_trPr().append(rep)
            for r in rows:
                cells = t.add_row().cells
                for i, v in enumerate(r):
                    cells[i].text = clean(v)
            for ri, row in enumerate(t.rows):
                cant = OxmlElement("w:cantSplit")
                row._tr.get_or_add_trPr().append(cant)
                for i, cell in enumerate(row.cells):
                    cell.width = Inches(9.4 * w[i] / 100)
                    for p in cell.paragraphs:
                        p.paragraph_format.space_after = Pt(1)
                        p.paragraph_format.keep_with_next = ri == 0
                        for run in p.runs:
                            run.font.size = Pt(9)
            doc.add_paragraph().paragraph_format.space_after = Pt(2)
    doc.save(path)


def write(case, store, analysis) -> list[Path]:
    from .html_report import write_html
    cp = case.root / "conclusions.json"
    c = json.loads(cp.read_text()) if cp.exists() else None
    blocks = build(case, store, analysis, c)
    md, dx = case.out / "report.md", case.out / "report.docx"
    md.write_text(to_markdown(blocks))
    write_html(case, store, analysis, c)
    to_docx(blocks, dx, f"{case.meta['case_id']}  |  Draft, confidential")
    case.log("report_written", ai_conclusions=bool(c))
    return [md, dx]
