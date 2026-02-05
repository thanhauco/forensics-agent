from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evidence import Case
from .parsers import PARSERS, STORE_ONLY, parse_tz
from .store import Store


def _analysis(case):
    p = case.root / "analysis.json"
    if not p.exists():
        raise SystemExit("Run `analyze` first.")
    return json.loads(p.read_text())


def run_analysis(case, say=print):
    from .analysis import analyse
    problems, _ = case.verify()
    if problems:
        raise SystemExit("Stopped, integrity check failed:\n  " + "\n  ".join(problems))
    store = Store(case.db_path)
    for eid, n in store.rebuild(case).items():
        name = next(e["name"] for e in case.meta["evidence"] if e["id"] == eid)
        say(f"  {eid} {name}: {n} events" + ("   <-- nothing parsed, check the kind" if not n else ""))
    # Earlier AI conclusions may not match the new analysis.
    (case.root / "conclusions.json").unlink(missing_ok=True)
    a = analyse(case, store)
    top = a["entry_points"][0] if a["entry_points"] else None
    say(f"\n{a['event_count']} events, {len(a['findings'])} findings, {len(a['iocs'])} IOCs")
    say(f"Entry point: {top['user']} on {top['host']} from {top['src_ip']} at {top['time']} ({top['confidence']} confidence)"
        if top else "Entry point: not determined")
    say(f"Exfiltration: {a['exfiltration']['verdict']}"
        + "".join(f"\n  {t['size']} {t['from']} -> {t['to']} ({t['rating']})" for t in a["exfiltration"]["transfers"]))
    say(f"Gaps to note: {len(a['gaps'])}")
    return store, a


def main(argv=None):
    ap = argparse.ArgumentParser(prog="forensics-agent", description=__import__("forensics_agent.agent", fromlist=["x"]).__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="open a case")
    p.add_argument("case")
    p.add_argument("--id", required=True)
    p.add_argument("--customer", required=True)
    p.add_argument("--analyst", required=True)
    p.add_argument("--internal", action="append", default=[], metavar="CIDR", help="customer-owned public range")
    p.add_argument("--known-good", action="append", default=[], metavar="CIDR=REASON")

    p = sub.add_parser("add", help="hash and add one evidence file")
    p.add_argument("case")
    p.add_argument("file")
    p.add_argument("--kind", required=True, choices=[*PARSERS, *STORE_ONLY])
    p.add_argument("--host", required=True)
    p.add_argument("--tz", default="+00:00", help="offset for logs without one; write negatives as --tz=-06:00")
    p.add_argument("--year", type=int, help="for syslog without a year")
    p.add_argument("--note", default="")

    for name, h in (("analyze", "parse and analyse; runs entirely on this machine"), ("report", "write report.md and report.docx"),
                    ("verify", "re-hash evidence and check the custody log")):
        sub.add_parser(name, help=h).add_argument("case")

    p = sub.add_parser("investigate", help="have Claude work the case")
    p.add_argument("case")
    p.add_argument("--model", default=None)
    p.add_argument("--max-turns", type=int, default=40)
    p.add_argument("--allow-api", action="store_true", help="confirm you may send log excerpts from this case to the Claude API")

    p = sub.add_parser("package", help="zip evidence, custody log and report for the customer")
    p.add_argument("case")
    p.add_argument("dest")
    p = sub.add_parser("carve", help="recover files from a raw image")
    p.add_argument("image")
    p.add_argument("out")
    p = sub.add_parser("entropy", help="show which parts of a file are encrypted")
    p.add_argument("file")
    p = sub.add_parser("demo", help="build and analyse a made-up ransomware case")
    p.add_argument("dir")
    a = ap.parse_args(argv)

    if a.cmd == "carve":
        from .recover import carve
        rows = carve(Path(a.image), Path(a.out))
        (Path(a.out) / "carved.json").write_text(json.dumps(rows, indent=2))
        print(f"{len(rows)} files recovered to {a.out}. Fragmented files will be incomplete; open each one to check it.")
        return
    if a.cmd == "entropy":
        from .recover import entropy_map
        r = entropy_map(Path(a.file))
        print(f"{r['file']}: {r['random_share']:.0%} looks encrypted. {r['reading']}.")
        for x in r["regions"][:40]:
            print(f"  {x['start']:>14} - {x['end']:<14} {x['kind']}")
        return
    if a.cmd == "demo":
        from .demo import make_case
        case = make_case(Path(a.dir))
        store, an = run_analysis(case)
        from .report import write
        print("\nReport:", *write(case, store, an))
        return
    if a.cmd == "init":
        import ipaddress
        good = dict(x.partition("=")[::2] for x in a.known_good)
        for net, why in good.items():
            ipaddress.ip_network(net)
            if not why:
                raise SystemExit(f"Give a reason for {net}: --known-good {net}=REASON")
        for net in a.internal:
            ipaddress.ip_network(net)
        Case.create(a.case, a.id, a.customer, a.analyst, a.internal, good)
        print(f"Case {a.id} opened in {a.case}")
        return

    case = Case(a.case)
    if a.cmd == "add":
        parse_tz(a.tz)
        e = case.add_evidence(a.file, a.kind, a.host, a.tz, a.year, a.note)
        print(f"{e['id']} {e['name']}  sha256 {e['sha256']}")
    elif a.cmd == "analyze":
        run_analysis(case)
    elif a.cmd == "investigate":
        if not a.allow_api:
            raise SystemExit("This sends log excerpts from the case to the Claude API. Common credential formats are masked, "
                             "but names, addresses and commands are not.\nIf the engagement allows that, add --allow-api.")
        from .agent import DEFAULT_MODEL, investigate
        from .report import write
        store, an = Store(case.db_path), _analysis(case)
        investigate(case, store, an, model=a.model or DEFAULT_MODEL, max_turns=a.max_turns)
        print("Conclusions accepted. Report:", *write(case, store, an))
    elif a.cmd == "report":
        from .report import write
        print(*write(case, Store(case.db_path), _analysis(case)), sep="\n")
    elif a.cmd == "verify":
        problems, head = case.verify()
        print("\n".join(problems) if problems else f"All evidence matches its intake hash.\nCustody log head: {head}")
        sys.exit(bool(problems))
    elif a.cmd == "package":
        print(case.package(Path(a.dest)))


if __name__ == "__main__":
    main()
