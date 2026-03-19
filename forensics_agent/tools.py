"""Read-only tools the investigator can call, and the check its conclusions must pass."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import timedelta

from .detections import decode_powershell, ts

STR, INT = {"type": "string"}, {"type": "integer"}
EVENTS = {"type": "array", "items": STR, "description": "IDs of the events that show this, e.g. ev-1a2b3c4d5e"}
CONF = {"type": "string", "enum": ["high", "medium", "low"]}


def _claim(desc):
    return {"type": "object", "description": desc, "required": ["statement", "confidence", "events"],
            "properties": {"statement": STR, "confidence": CONF, "events": EVENTS}}


TOOLS = [
    {"name": "overview", "description": "Evidence held, the time range each source covers, known gaps, and event counts. Start here.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "findings", "description": "Rule hits with ATT&CK technique, hosts, accounts and event IDs. Leads, not proof.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "entry_candidates", "description": "External logins and web shells ranked as possible entry points, with the reason for every point scored.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "exfiltration", "description": "Large outbound transfers and cloud object reads, including those excluded as known good.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "attack_paths", "description": "Shortest cited attack paths and blast radius from entry candidates to impact or exfiltration nodes.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "beaconing", "description": "Periodic outbound connections to external destinations (possible C2 beaconing) with jitter statistics.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "host_profile", "description": "Summary dossier for a single host: risk score, time range, users, findings, and event type counts.",
     "input_schema": {"type": "object", "required": ["host"], "properties": {"host": STR}}},
    {"name": "event_window", "description": "Events occurring within +/- minutes of a specific event ID (same host by default, or all hosts).",
     "input_schema": {"type": "object", "required": ["id"], "properties": {
         "id": STR, "minutes": {**INT, "description": "1 to 120, default 15"},
         "same_host": {"type": "boolean"}, "limit": {**INT, "description": "Up to 100, default 30"}}}},
    {"name": "search_events", "description": "Search normalised events. All filters are optional and combined with AND. Times are UTC ISO 8601. Returns the total and one page.",
     "input_schema": {"type": "object", "properties": {
         "text": {**STR, "description": "Words that must all appear in the message, command, process or code"},
         "host": STR, "user": STR, "ip": STR, "type": STR, "kind": STR, "start": STR, "end": STR,
         "limit": {**INT, "description": "Up to 100, default 30"}, "offset": INT}}},
    {"name": "get_event", "description": "One event in full, with the original log text and any decoded PowerShell.",
     "input_schema": {"type": "object", "required": ["id"], "properties": {"id": STR}}},
    {"name": "pivot", "description": "Everywhere an IP, account, file name or hash appears: counts by host and type, with first and last time.",
     "input_schema": {"type": "object", "required": ["value"], "properties": {"value": STR}}},
    {"name": "submit_conclusions", "description": "Submit final conclusions. Rejected, with reasons, if any cited event does not exist or does not support the addresses and times stated.",
     "input_schema": {"type": "object",
                      "required": ["summary", "entry_point", "root_cause", "exfiltration", "narrative",
                                   "alternatives", "open_questions", "recommendations"],
                      "properties": {
                          "summary": _claim("Three or four plain sentences for an executive"),
                          "entry_point": _claim("How and when the attacker got in"),
                          "root_cause": _claim("The weakness that allowed it"),
                          "exfiltration": _claim("What data left or may have left. Logs show volume, not contents."),
                          "narrative": {"type": "array", "items": {
                              "type": "object", "required": ["time", "statement", "events"],
                              "properties": {"time": {**STR, "description": "UTC ISO 8601"}, "statement": STR, "events": EVENTS}}},
                          "alternatives": {"type": "array", "items": STR, "description": "Other explanations considered, and why each was set aside"},
                          "open_questions": {"type": "array", "items": STR},
                          "recommendations": {"type": "array", "items": STR, "description": "Containment and follow-up for people to carry out"}}}},
]

SECRETS = [
    (re.compile(r"(?i)(pass(?:word|wd)?|pwd|secret(?:accesskey)?|token|api[_-]?key)(\"?\s*[=:]\s*\"?)([^\s\"',;&}]{4,})"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(\s[-/](?:p|pass|password)[ :=])(\S{4,})"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(net1?(?:\.exe)?\s+user\s+\S+\s+)(?!/)(\S+)"), r"\1[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
]


SUDO_PWD = re.compile(r"\bPWD=(?=/)")     # sudo's working directory, not a password


def redact(s: str) -> str:
    """Best effort: masks common credential shapes before text leaves this machine."""
    s = SUDO_PWD.sub("CWD\0", s)
    for rx, rep in SECRETS:
        s = rx.sub(rep, s)
    return s.replace("CWD\0", "PWD=")


def _brief(e) -> dict:
    d = {"id": e.id, "ts": e.ts, "host": e.host, "type": e.type, "user": e.user, "src_ip": e.src_ip, "dst_ip": e.dst_ip,
         "command": redact(e.command)[:400], "bytes_out": e.bytes_out, "code": e.code}
    if not e.command:
        d["message"] = redact(e.message)[:300]
    return {k: v for k, v in d.items() if v}


IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
TIME = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d")


def check(conclusions: dict, store) -> list[str]:
    """Reasons to reject. Catches invented events, and addresses or times the cited events do not contain.

    It cannot judge whether the reasoning is right. That is the analyst's job.
    """
    problems = []
    claims = [(k, conclusions.get(k)) for k in ("summary", "entry_point", "root_cause", "exfiltration")]
    claims += [(f"narrative[{i}]", c) for i, c in enumerate(conclusions.get("narrative") or [])]
    if not conclusions.get("narrative"):
        problems.append("narrative is empty")
    for name, c in claims:
        if not isinstance(c, dict) or not c.get("statement"):
            problems.append(f"{name}: missing")
            continue
        ids = c.get("events") or []
        events = [store.get(i) for i in ids]
        for i, e in zip(ids, events):
            if e is None:
                problems.append(f"{name}: event {i} does not exist")
        events = [e for e in events if e]
        low_ok = name in ("exfiltration", "entry_point", "root_cause") and c.get("confidence") == "low"
        if not events:
            if not low_ok:
                problems.append(f"{name}: cite at least one event, or lower the confidence and say what is unknown")
            if not low_ok or not (IPV4.search(c["statement"]) or TIME.search(c["statement"])):
                continue
        text = " ".join(f"{e.raw} {e.src_ip} {e.dst_ip}" for e in events)
        for ip in set(IPV4.findall(c["statement"])):
            if not re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.]*\d)", text):
                problems.append(f"{name}: {ip} is not in any event cited for it")
        minutes = {e.ts[:16] for e in events}
        times = [t.replace(" ", "T") for t in TIME.findall(c["statement"])]
        if name.startswith("narrative"):
            times.append(str(c.get("time", ""))[:16])
        for t in set(times):
            if t not in minutes:
                problems.append(f"{name}: time {t} does not match any event cited for it")
        if c.get("confidence") == "high" and len({e.evidence for e in events}) < 2:
            problems.append(f"{name}: high confidence needs events from at least two evidence items")
    return problems


class Toolbox:
    def __init__(self, case, store, analysis):
        self.case, self.store, self.analysis = case, store, analysis
        self.conclusions = None

    def call(self, name: str, args: dict) -> tuple[str, bool]:
        """Returns (result, is_error)."""
        fn = getattr(self, "t_" + name, None)
        if fn is None:
            return f"No tool called {name}", True
        try:
            result = fn(**args)
        except (TypeError, ValueError) as err:
            return f"Bad arguments: {err}", True
        if name == "submit_conclusions" and result:
            return "Rejected:\n- " + "\n- ".join(result), True
        return json.dumps(result if result is not None else "Accepted"), False

    def t_overview(self):
        return {"evidence": [{k: e[k] for k in ("id", "name", "kind", "host")} for e in self.case.meta["evidence"]],
                "coverage": self.analysis["coverage"], "gaps": self.analysis["gaps"],
                "known_good": self.case.meta["known_good"], "events": self.analysis["event_count"]}

    def t_findings(self):
        return [{**f, "events": f["events"][:8] + f["events"][-2:] if len(f["events"]) > 10 else f["events"],
                 "event_count": len(f["events"]), "detail": redact(f["detail"])} for f in self.analysis["findings"]]

    def t_entry_candidates(self):
        return self.analysis["entry_points"][:8]

    def t_exfiltration(self):
        return self.analysis["exfiltration"]

    def t_attack_paths(self):
        g = self.analysis.get("attack_graph") or {}
        return {"paths": g.get("paths", []), "blast_radius": g.get("blast_radius", {})}

    def t_beaconing(self):
        return {"beacons": self.analysis.get("beacons", []),
                "impossible_travel": self.analysis.get("impossible_travel", [])}

    def t_host_profile(self, host: str):
        _, rows = self.store.search(host=host, limit=500)
        exact = [e for e in rows if e.host.lower() == host.lower()] or rows
        if not exact:
            raise ValueError(f"no events for host {host}")
        findings = [f for f in self.analysis.get("findings", []) if host in f["hosts"]]
        score = next((h for h in self.analysis.get("host_scores", []) if h["host"].lower() == host.lower()), None)
        return {
            "host": exact[0].host,
            "risk": score,
            "events": len(exact),
            "first": min(e.ts for e in exact),
            "last": max(e.ts for e in exact),
            "users": sorted({e.user for e in exact if e.user})[:30],
            "types": dict(Counter(e.type for e in exact)),
            "findings": [{"id": f["id"], "severity": f["severity"], "title": f["title"], "technique": f["technique"]}
                         for f in findings],
        }

    def t_event_window(self, id: str, minutes: int = 15, same_host: bool = True, limit: int = 30):
        anchor = self.store.get(id)
        if not anchor:
            raise ValueError(f"no event {id}")
        mins = max(1, min(int(minutes), 120))
        lim = max(1, min(int(limit), 100))
        center = ts(anchor)
        start = (center - timedelta(minutes=mins)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        end = (center + timedelta(minutes=mins)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        total, rows = self.store.search(host=anchor.host if same_host else "", start=start, end=end, limit=lim)
        return {"anchor": anchor.id, "window_minutes": mins, "start": start, "end": end,
                "total": total, "events": [_brief(e) for e in rows]}

    def t_search_events(self, limit=30, offset=0, **filters):
        total, rows = self.store.search(limit=max(1, min(int(limit), 100)), offset=max(0, int(offset)), **filters)
        return {"total": total, "events": [_brief(e) for e in rows]}

    def t_get_event(self, id):
        e = self.store.get(id)
        if not e:
            raise ValueError(f"no event {id}")
        return {**_brief(e), "evidence": e.evidence, "record": e.record, "raw": redact(e.raw)[:4000],
                "decoded_powershell": redact(decode_powershell(e.command))}

    def t_pivot(self, value):
        if len(value) < 3:
            raise ValueError("give at least 3 characters")
        low, groups = value.lower(), defaultdict(list)
        for e in self.store.all():
            if low in e.raw.lower() or low in (e.user.lower(), e.src_ip, e.dst_ip):
                groups[e.host].append(e)
        return {h: {"count": len(v), "first": v[0].ts, "last": v[-1].ts, "types": Counter(e.type for e in v),
                    "sample": [e.id for e in v[:3]]} for h, v in groups.items()}

    def t_submit_conclusions(self, **conclusions):
        problems = check(conclusions, self.store)
        if not problems:
            self.conclusions = conclusions
        return problems or None
