"""Entry point, exfiltration, coverage gaps and IOCs."""
from __future__ import annotations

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
