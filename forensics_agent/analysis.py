"""Entry point, exfiltration, coverage gaps and IOCs."""
from __future__ import annotations

import csv
import io
import json
import re
import uuid
from collections import defaultdict
from datetime import timedelta

from .detections import Finding, ts
from .net import is_external, known_good, size
from .parsers import Event

GENERIC = {"root", "administrator", "admin", "system", ""}


def entry_points(events: list[Event], findings: list[Finding], case) -> list[dict]:
    """Rank external logins (and web shells) by how well they explain what followed.

    A ranking, not a verdict: every point given is listed so an analyst can disagree.
    """
    serious = [f for f in findings if f.severity == "high" and f.rule != "guessing"]
    if not serious:
        return []
    onset = min(f.first for f in serious if f.rule != "guessing-success") if any(
        f.rule != "guessing-success" for f in serious) else serious[0].first
    bad_users = {u.lower().split("@")[0] for f in serious for u in f.users} - GENERIC
    guessed = {}
    by_id = {e.id: e for e in events}
    for f in findings:
        if f.rule == "guessing-success":
            guessed[(by_id[f.events[0]].src_ip, f.hosts[0])] = f
    logins = defaultdict(list)
    for e in events:
        if e.type == "auth_success" and is_external(e.src_ip, case):
            logins[(e.src_ip, e.user, e.host)].append(e)
    out = []
    for (ip, user, host), evs in logins.items():
        first, score, why = evs[0], 0, []
        short = user.lower().split("@")[0]
        if why_ok := known_good(ip, case):
            score -= 5
            why.append(f"address is listed as known good: {why_ok}")
        if f := guessed.get((ip, host)):
            score += 3
            why.append(f"login followed password guessing from the same address ({f.id})")
        if short in bad_users:
            score += 3
            why.append("the same account appears in later high-severity activity")
        later = [e for e in events if e.src_ip == ip and e.host != host and e.ts >= first.ts]
        if later:
            score += 1
            why.append(f"the same address also reached {', '.join(sorted({e.host for e in later})[:4])}")
        mfa = first.extra.get("mfa", "")
        if mfa in ("No", "singleFactorAuthentication"):
            score += 1
            why.append("the login used a single factor")
        if first.ts <= onset:
            gap = ts(onset) - ts(first)
            if gap <= timedelta(days=7):
                score += 2
                why.append(f"it came {_span(gap)} before the first other high-severity activity")
        else:
            score -= 3
            why.append("it came after malicious activity had already started")
        if score > 0:
            out.append({"score": score, "time": first.ts, "host": host, "user": user, "src_ip": ip,
                        "logins": len(evs), "why": why, "how": "external login",
                        "events": [first.id] + _follow_on(short, first, serious, by_id)})
    for f in findings:
        if f.rule == "web-shell" and f.first <= onset:
            out.append({"score": 6, "time": f.first, "host": f.hosts[0], "user": "", "src_ip": "", "logins": 0,
                        "why": ["script written under a web root at or before the first high-severity activity"],
                        "events": f.events[:5], "how": "web shell"})
    out.sort(key=lambda c: (-c["score"], c["time"]))
    for c in out:
        c["confidence"] = "high" if c["score"] >= 8 else "medium" if c["score"] >= 5 else "low"
    if len(out) > 1 and out[0]["score"] - out[1]["score"] < 2 and out[0]["confidence"] == "high":
        out[0]["confidence"] = "medium"
        out[0]["why"].append("a second candidate scores almost as well")
    return out


def _follow_on(user, login, serious, by_id) -> list[str]:
    """The first later high-severity event by the same account, which links the login to the attack."""
    later = [by_id[i] for f in serious for i in f.events
             if user not in GENERIC and by_id[i].user.lower() == user and by_id[i].ts > login.ts and by_id[i].host != login.host]
    return [min(later, key=lambda e: e.ts).id] if later else []


def _span(d: timedelta) -> str:
    m = int(d.total_seconds() // 60)
    return f"{m} minutes" if m < 120 else f"{m // 60} hours" if m < 2880 else f"{m // 1440} days"


def exfiltration(events: list[Event], findings: list[Finding], case) -> dict:
    """Outbound volume to external addresses, plus cloud object reads by external callers."""
    threshold = case.meta["exfil_threshold_bytes"]
    tools = [f for f in findings if f.tactic == "Exfiltration" or f.rule == "staging"]
    flows, reads = defaultdict(list), defaultdict(list)
    for e in events:
        if e.type == "network" and e.bytes_out and is_external(e.dst_ip, case) and not is_external(e.src_ip, case):
            flows[(e.src_ip, e.dst_ip)].append(e)
        elif e.kind == "aws" and e.code == "GetObject" and not e.extra.get("error") and is_external(e.src_ip, case):
            reads[(e.user, e.src_ip, e.extra.get("bucket", ""))].append(e)
    transfers, excluded = [], []
    for (src, dst), evs in flows.items():
        total = sum(e.bytes_out for e in evs)
        if total < threshold:
            continue
        row = {"what": "network", "from": src, "to": dst, "bytes": total, "size": size(total), "records": len(evs),
               "first": evs[0].ts, "last": evs[-1].ts, "events": [e.id for e in evs[:5]]}
        if why := known_good(dst, case):
            excluded.append({**row, "reason": why})
        else:
            near = [f for f in tools if ts(f.first) <= ts(evs[-1]) and ts(evs[0]) - ts(f.last) <= timedelta(hours=24)]
            row["rating"] = "likely" if near else "possible"
            row["related"] = [f.id for f in near]
            transfers.append(row)
    bad_ips = {e.src_ip for e in events if e.kind == "aws"} & {
        ip for f in findings if f.severity == "high" for ip in _finding_ips(f, events)}
    for (user, ip, bucket), evs in reads.items():
        if known_good(ip, case) or ip not in bad_ips:
            continue
        total = sum(e.bytes_out for e in evs)
        transfers.append({"what": "cloud", "from": f"s3://{bucket}", "to": ip, "user": user, "bytes": total,
                          "size": size(total), "records": len(evs), "first": evs[0].ts, "last": evs[-1].ts,
                          "events": [e.id for e in evs[:5]], "rating": "likely", "related": []})
    has_net = any(e.type == "network" and e.kind == "firewall" for e in events)
    verdict = ("likely" if any(t["rating"] == "likely" for t in transfers) else "possible" if transfers or tools
               else "no evidence found" if has_net else "undetermined")
    return {"verdict": verdict, "transfers": sorted(transfers, key=lambda t: -t["bytes"]), "excluded": excluded,
            "network_logs": has_net, "threshold": size(threshold)}


def _finding_ips(f: Finding, events: list[Event]) -> set[str]:
    ids = set(f.events)
    return {e.src_ip for e in events if e.id in ids and e.src_ip}


def gaps(events: list[Event], findings: list[Finding], coverage: list[dict], case) -> list[str]:
    """What the evidence cannot show. These go in the report next to the conclusions they limit."""
    out, kinds = [], {c["kind"] for c in coverage}
    if "firewall" not in kinds:
        out.append("No firewall or flow logs were supplied, so outbound data volume cannot be measured.")
    if serious := [f for f in findings if f.severity == "high"]:
        start = min(f.first for f in serious)
        for c in coverage:
            if c["first"] > start:
                out.append(f"{c['host']} ({c['kind']}, {c['evidence']}) only has records from {c['first']}, after the "
                           f"earliest suspicious activity at {start}.")
            elif ts(start) - ts(c["first"]) < timedelta(days=1) and c["kind"] in ("firewall", "windows", "aws", "entra"):
                out.append(f"{c['host']} ({c['kind']}, {c['evidence']}) starts less than a day before the earliest "
                           "suspicious activity, so earlier access could have gone unseen.")
    for f in findings:
        if f.rule in ("log-cleared", "wevtutil", "unix-log-wipe", "cloud-log-off", "history-clear") and f.severity == "high":
            out.append(f"{f.title} on {', '.join(f.hosts)} at {f.first} ({f.id}): activity there may be missing from the logs.")
    if any(c["kind"] == "aws" for c in coverage) and not any(e.kind == "aws" and e.code == "GetObject" for e in events):
        out.append("CloudTrail has no S3 object-level events, so reads of stored files would not be visible.")
    stored = [e for e in case.meta["evidence"] if e["kind"] in ("disk_image", "memory_image", "other")]
    if stored:
        out.append("Held but not examined by this tool: " + ", ".join(f"{e['id']} {e['name']}" for e in stored) + ".")
    return out


# --- IOCs -------------------------------------------------------------------------
HASH = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
URL = re.compile(r"\bhttps?://[^\s'\"<>)]+", re.I)
DROPPED = re.compile(r"(?:[A-Z]:\\(?:Users\\Public|Windows\\Temp|ProgramData|Temp|PerfLogs)\\[^\s\"',;]+"
                     r"|/(?:tmp|scratch|var/tmp|dev/shm)/[^\s\"',;]+)", re.I)


def iocs(events: list[Event], findings: list[Finding], exfil: dict, case) -> list[dict]:
    """Indicators drawn only from events tied to a finding or a suspected transfer."""
    found: dict[tuple, dict] = {}
    by_id = {e.id: e for e in events}

    def add(kind, value, e, source, note):
        r = found.setdefault((kind, value.lower()), {"type": kind, "value": value, "first": e.ts, "last": e.ts,
                                                     "sources": set(), "events": [], "note": note})
        r["first"], r["last"] = min(r["first"], e.ts), max(r["last"], e.ts)
        r["sources"].add(source)
        if len(r["events"]) < 5 and e.id not in r["events"]:
            r["events"].append(e.id)

    from .detections import decode_powershell
    for f in findings:
        if f.severity == "low" and f.rule != "guessing":
            continue
        for e in (by_id[i] for i in f.events):
            for ip in (e.src_ip, e.dst_ip):
                if ip and is_external(ip, case) and not known_good(ip, case):
                    add("ip", ip, e, f.id, f.title)
            if f.rule == "guessing":
                continue
            text = f"{e.command} {decode_powershell(e.command)} {e.process} {e.message}"
            for v in URL.findall(text):
                add("url", v.rstrip(".,;"), e, f.id, f.title)
            for v in DROPPED.findall(text):
                add("file", v.rstrip(".,;)"), e, f.id, f.title)
            for v in HASH.findall(f"{text} {e.extra.get('sha256', '')} {e.extra.get('Hashes', '')}"):
                add("hash", v.lower(), e, f.id, f.title)
            if key := (json.loads(e.raw).get("responseElements") or {}).get("accessKey", {}).get("accessKeyId") \
                    if e.kind == "aws" and e.code == "CreateAccessKey" else "":
                add("cloud_key", key, e, f.id, f.title)
            if f.rule == "account-created" and e.kind == "windows":
                add("account", e.extra.get("TargetUserName") or e.user, e, f.id, f.title)
            elif f.rule == "account-created":
                add("account", e.user, e, f.id, f.title)
            if f.severity == "high" and e.type != "auth_failure" and e.user and e.user.lower() not in GENERIC and "$" not in e.user:
                add("used_account", e.user, e, f.id, "Existing account used in attacker activity")
    # Keys used from an attacker address, even in calls no rule matched.
    bad = {r["value"] for (k, _), r in found.items() if k == "ip"
           and not r["sources"] <= {f.id for f in findings if f.rule == "guessing"}}
    for e in events:
        if e.kind == "aws" and e.src_ip in bad and e.extra.get("key"):
            add("cloud_key", e.extra["key"], e, "cloud", "Access key used from an attacker address")
    for r in list(found.values()):      # an account the attacker made is not also a compromised one
        if r["type"] == "account":
            found.pop(("used_account", r["value"].lower()), None)
    for t in exfil["transfers"]:
        for i in t["events"]:
            add("ip", t["to"], by_id[i], "exfil", "Destination of a suspected data transfer")
    rows = []
    for r in found.values():
        only_noise = r["sources"] <= {f.id for f in findings if f.rule == "guessing"}
        r["sources"] = sorted(r["sources"])
        r["confidence"] = "low" if only_noise else "high" if r["type"] in ("hash", "cloud_key") or len(r["sources"]) > 1 \
            else "medium"
        r["action"] = {"ip": "Block and hunt; check first for shared hosting", "url": "Block and hunt",
                       "file": "Hunt on all hosts", "hash": "Block on endpoints and hunt",
                       "account": "Disable and review use",
                       "used_account": "Reset credentials, end sessions, review use", "cloud_key": "Deactivate and review use"}[r["type"]]
        rows.append(r)
    rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(rows, key=lambda r: (rank[r["confidence"]], r["type"], r["first"]))


def defang(v: str) -> str:
    return re.sub(r"^http", "hxxp", v, flags=re.I).replace(".", "[.]")


def iocs_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "confidence", "first_seen_utc", "last_seen_utc", "action", "note", "findings", "events"])
    for r in rows:
        cells = [r["type"], r["value"], r["confidence"], r["first"], r["last"], r["action"], r["note"],
                 " ".join(r["sources"]), " ".join(r["events"])]
        # Values come from attacker-controlled logs; stop spreadsheets reading them as formulas.
        w.writerow(["'" + c if c[:1] in "=+-@\t" and c else c for c in cells])
    return buf.getvalue()


def iocs_stix(rows: list[dict], case) -> dict:
    ns = uuid.uuid5(uuid.NAMESPACE_URL, "forensics-agent/" + case.meta["case_id"])
    created = case.meta["created"].replace("Z", ".000Z")
    ident = f"identity--{uuid.uuid5(ns, 'analyst')}"
    objs = [{"type": "identity", "spec_version": "2.1", "id": ident, "created": created, "modified": created,
             "name": case.meta["analyst"], "identity_class": "individual"}]
    for r in rows:
        v = r["value"].replace("\\", "\\\\").replace("'", "\\'")
        if r["type"] == "ip":
            pat = f"[ipv{6 if ':' in v else 4}-addr:value = '{v}']"
        elif r["type"] == "url":
            pat = f"[url:value = '{v}']"
        elif r["type"] == "hash":
            pat = f"[file:hashes.'{ {32: 'MD5', 40: 'SHA-1', 64: 'SHA-256'}[len(v)] }' = '{v}']"
        elif r["type"] == "file":
            pat = f"[file:name = '{re.split(r'[/]|\\\\\\\\', v)[-1]}']"
        elif r["type"] in ("account", "used_account"):
            pat = f"[user-account:account_login = '{v}']"
        else:
            pat = f"[user-account:user_id = '{v}']"
        objs.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(ns, r['type'] + v)}",
                     "created": created, "modified": created, "created_by_ref": ident, "name": f"{r['type']}: {r['value']}",
                     "description": r["note"], "pattern": pat, "pattern_type": "stix",
                     "valid_from": r["first"], "confidence": {"high": 85, "medium": 50, "low": 15}[r["confidence"]]})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(ns, json.dumps([r['value'] for r in rows]))}", "objects": objs}


def analyse(case, store) -> dict:
    from .detections import detect
    events = store.all()
    if not events:
        raise SystemExit("No events. Add evidence first, or check that the evidence kind is right.")
    findings = detect(events, case)
    cov = store.coverage()
    ex = exfiltration(events, findings, case)
    result = {"findings": [f.as_dict() for f in findings], "entry_points": entry_points(events, findings, case),
              "exfiltration": ex, "iocs": iocs(events, findings, ex, case), "coverage": cov,
              "gaps": gaps(events, findings, cov, case), "event_count": len(events)}
    (case.root / "analysis.json").write_text(json.dumps(result, indent=2))
    (case.out / "iocs.csv").write_text(iocs_csv(result["iocs"]))
    (case.out / "iocs.stix.json").write_text(json.dumps(iocs_stix(result["iocs"], case), indent=2))
    case.log("analysed", events=len(events), findings=len(findings))
    return result
