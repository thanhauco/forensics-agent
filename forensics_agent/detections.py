"""Detection rules. Each hit is a lead for an analyst, tied to the events behind it.

Technique IDs follow ATT&CK Enterprise v20. Older references will show some of these
as T1562.* or T1070.001, which ATT&CK has since revoked.
"""
from __future__ import annotations

import base64
import json
import math
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .net import is_external, known_good
from .parsers import Event

ORDER = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Impairment", "Stealth",
         "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
         "Exfiltration", "Impact"]


@dataclass
class Finding:
    rule: str
    title: str
    tactic: str
    technique: str
    severity: str             # high / medium / low
    events: list[str]
    first: str
    last: str
    hosts: list[str]
    users: list[str] = field(default_factory=list)
    detail: str = ""
    id: str = ""

    def as_dict(self):
        return asdict(self)


# (rule, title, tactic, technique, severity, event types, pattern over command + process + message)
TEXT_RULES = [
    ("shadow-delete", "Volume shadow copies or backups deleted", "Impact", "T1490", "high", ("process", "script"),
     r"vssadmin(\.exe)?\W+delete\W+shadows|wmic.*shadowcopy.*delete|wbadmin\W+delete|bcdedit.*recoveryenabled\W+no"
     r"|vssadmin.*resize\W+shadowstorage"),
    ("esxi-vm-kill", "ESXi virtual machines powered off or killed", "Impact", "T1529", "high", ("process",),
     r"vim-cmd\s+vmsvc/power\.(off|shutdown)|esxcli\s+.*vm\s+process\s+kill"),
    ("esxi-snapshot-delete", "ESXi snapshots removed", "Impact", "T1490", "high", ("process",),
     r"vim-cmd\s+vmsvc/snapshot\.removeall"),
    ("esxi-vmfs-exec", "Unusual binary run against ESXi datastores", "Impact", "T1486", "high", ("process",),
     r"(^|\s|;)(\./|/tmp/|/scratch/)\S+.*?/vmfs/volumes"),
    ("ransom-note", "Ransom note or mass file rename", "Impact", "T1486", "high",
     ("file_created", "disk_artifact", "process"),
     r"(readme|recover|restore|decrypt|how[_ -]?to)[\w \-]*(decrypt|unlock|recover|restore|files)[\w \-]*\.(txt|hta|html)"
     r"|akira_readme\.txt|\.(locked|encrypted|lockbit|akira)\b"),
    ("service-stop", "Security, backup or database services stopped", "Impact", "T1489", "medium",
     ("process", "script"),
     r"(net1?(\.exe)?\W+stop|sc(\.exe)?\W+(stop|config)|stop-service|systemctl\s+stop|taskkill).*?"
     r"(veeam|sql|vss|backup|sophos|defend|exchange|crowdstrike|sentinel)"),
    ("defender-off", "Endpoint protection turned off or excluded", "Defense Impairment", "T1685", "high",
     ("process", "script"),
     r"(set|add)-mppreference.*(disable\w+\W+(\$?true|1)|exclusion\w+)|esxcli\s+.*execinstalledonly.*(false|-i\s*0)"),
    ("firewall-off", "Host firewall turned off", "Defense Impairment", "T1686", "high", ("process", "script"),
     r"netsh.*firewall.*state\W+off|set-netfirewallprofile.*enabled\W+(\$?false)|esxcli\s+network\s+firewall\s+set.*false"
     r"|ufw\s+disable|iptables\s+-F"),
    ("history-clear", "Shell history or logs wiped", "Stealth", "T1070.003", "high", ("process",),
     r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|rm\s+.*(\.ash_history|\.bash_history)"),
    ("unix-log-wipe", "Linux or ESXi log files deleted", "Defense Impairment", "T1685.006", "high", ("process",),
     r"(rm|truncate|shred)\s+.*(/var/log|/var/run/log|/scratch/log)"),
    ("wevtutil", "Event log cleared by command", "Defense Impairment", "T1685.005", "high", ("process", "script"),
     r"wevtutil(\.exe)?\W+(cl|clear-log)|clear-eventlog"),
    ("lsass-dump", "LSASS memory dumped", "Credential Access", "T1003.001", "high", ("process", "script"),
     r"comsvcs(\.dll)?.{0,20}minidump|procdump.*lsass|lsass.*\.dmp|sekurlsa|mimikatz"),
    ("ntds-dump", "Active Directory database copied", "Credential Access", "T1003.003", "high",
     ("process", "script"), r"ntdsutil.*ifm|ntds\.dit"),
    ("staging", "Data archived with a compression tool", "Collection", "T1560.001", "medium", ("process",),
     r"(7z[a]?|rar|winrar)(\.exe)?\W+a\s|tar\s+-?c\w*z\w*f?\s.*(/home|/srv|/data|/var/www)"),
    ("exfil-tool", "File transfer tool often used for exfiltration", "Exfiltration", "T1567.002", "high",
     ("process", "script", "disk_artifact"), r"\brclone(\.exe)?\b|megasync|megacmd|restic(\.exe)?\W.*backup"),
    ("exfil-scp", "Bulk copy over SSH or FTP", "Exfiltration", "T1048", "medium", ("process",),
     r"\b(winscp|pscp|filezilla)(\.exe|\.com)?\b|\bscp\s+-r\b"),
    ("rmm-tool", "Remote access tool present", "Command and Control", "T1219", "medium",
     ("process", "service_installed", "disk_artifact"),
     r"anydesk|screenconnect|atera|splashtop|teamviewer|rustdesk|meshagent"),
    ("encoded-ps", "Encoded or download-and-run PowerShell", "Execution", "T1059.001", "high", ("process", "script"),
     r"powershell.*\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}|downloadstring|\biex\b.*http"),
    ("psexec", "Remote execution service", "Execution", "T1569.002", "high", ("process", "service_installed"),
     r"psexe(c|svc)|paexec|\\\\127\.0\.0\.1\\admin\$"),
    ("ssh-key", "SSH authorized_keys changed", "Persistence", "T1098.004", "high", ("process", "disk_artifact"),
     r"authorized_keys"),
    ("ad-recon", "Domain accounts or trusts enumerated", "Discovery", "T1087.002", "low", ("process", "script"),
     r"nltest.*(trusts|dclist)|net1?(\.exe)?\W+group\W+.*domain admins.*(/domain|/dom)|adfind|sharphound|bloodhound"),
    ("web-shell", "Script file written under a web root", "Persistence", "T1505.003", "high",
     ("disk_artifact", "file_created"),
     # Only folders that should not hold scripts; every PHP file on a web server would be noise.
     r"(inetpub\\wwwroot|/var/www|htdocs)\S*(upload|tmp|temp|cache|images?|aspnet_client)\S*\.(aspx?|php|jspx?|ashx)\b"),
    ("web-shell-exec", "Suspicious web shell or command execution request", "Initial Access", "T1190", "high",
     ("http_request",),
     r"(cmd=|exec=|shell=|system\(|passthru\(|/bin/(?:ba)?sh|\bpowershell\b|whoami|cat\s+/etc/passwd|certutil)"
     r"|\.(?:php|aspx?|jsp)\?(?:cmd|c|e|exec|x)="),
    ("web-exploit-probe", "Web path traversal, SQLi, or JNDI exploit probe", "Initial Access", "T1190", "medium",
     ("http_request",),
     r"\.\./\.\.|%2e%2e%2f|\$\{jndi:|union\+select|union%20select|/wp-login\.php|/owa/auth/|/\.env\b"),
]
TEXT_RULES = [(*r[:6], re.compile(r[6], re.I | re.S)) for r in TEXT_RULES]

TYPE_RULES = {
    "log_cleared": ("log-cleared", "Windows event log cleared", "Defense Impairment", "T1685.005", "high"),
    "defender_disabled": ("defender-event", "Defender real-time protection disabled", "Defense Impairment", "T1685", "high"),
    "account_created": ("account-created", "Local or domain account created", "Persistence", "T1136", "medium"),
    "task_created": ("task-created", "Scheduled task created", "Persistence", "T1053.005", "medium"),
    "service_installed": ("service-installed", "New service installed", "Persistence", "T1543.003", "low"),
    "ssh_enabled": ("ssh-enabled", "SSH turned on for an ESXi host", "Lateral Movement", "T1021.004", "medium"),
    "malware_detected": ("av-detection", "Antivirus detection", "Execution", "T1204", "high"),
}

API_RULES = {  # API or operation name -> rule. Matched without case.
    "stoplogging": ("cloud-log-off", "Cloud audit logging stopped", "Defense Impairment", "T1685.002", "high"),
    "deletetrail": ("cloud-log-off", "Cloud audit logging stopped", "Defense Impairment", "T1685.002", "high"),
    "microsoft.insights/diagnosticsettings/delete":
        ("cloud-log-off", "Cloud audit logging stopped", "Defense Impairment", "T1685.002", "high"),
    "createaccesskey": ("cloud-key", "Cloud access key created", "Persistence", "T1098.001", "high"),
    "createuser": ("cloud-user", "Cloud account created", "Persistence", "T1136.003", "medium"),
    "attachuserpolicy": ("cloud-priv", "Cloud permissions raised", "Privilege Escalation", "T1098", "medium"),
    "microsoft.authorization/roleassignments/write":
        ("cloud-priv", "Cloud permissions raised", "Privilege Escalation", "T1098", "medium"),
    "deletesnapshot": ("cloud-backup-del", "Cloud snapshots or backups deleted", "Impact", "T1490", "high"),
    "deletedbsnapshot": ("cloud-backup-del", "Cloud snapshots or backups deleted", "Impact", "T1490", "high"),
    "deleterecoverypoint": ("cloud-backup-del", "Cloud snapshots or backups deleted", "Impact", "T1490", "high"),
    "microsoft.recoveryservices/vaults/delete":
        ("cloud-backup-del", "Cloud snapshots or backups deleted", "Impact", "T1490", "high"),
    "modifysnapshotattribute": ("cloud-share", "Snapshot shared with another account", "Exfiltration", "T1537", "high"),
    "microsoft.storage/storageaccounts/listkeys/action":
        ("storage-keys", "Storage account keys listed", "Credential Access", "T1552", "medium"),
    "new-inboxrule": ("inbox-rule", "Mailbox rule created", "Collection", "T1114.003", "medium"),
    "set-inboxrule": ("inbox-rule", "Mailbox rule created", "Collection", "T1114.003", "medium"),
    # GCP Cloud Audit Logs
    "google.logging.v2.configservicev2.deletesink":
        ("cloud-log-off", "Cloud audit logging stopped", "Defense Impairment", "T1685.002", "high"),
    "google.logging.v2.configservicev2.updatesink":
        ("cloud-log-off", "Cloud audit logging altered", "Defense Impairment", "T1685.002", "high"),
    "google.iam.admin.v1.createserviceaccountkey":
        ("cloud-key", "Cloud access key created", "Persistence", "T1098.001", "high"),
    "google.iam.admin.v1.createserviceaccount":
        ("cloud-user", "Cloud account created", "Persistence", "T1136.003", "medium"),
    "setiampolicy": ("cloud-priv", "Cloud permissions raised", "Privilege Escalation", "T1098", "medium"),
    "compute.snapshots.delete": ("cloud-backup-del", "Cloud snapshots or backups deleted", "Impact", "T1490", "high"),
    "storage.buckets.delete": ("cloud-backup-del", "Cloud storage bucket deleted", "Impact", "T1490", "high"),
}


def load_custom_rules(path: str | Path) -> list[tuple]:
    """Load custom detection rules from a JSON file.

    Each rule object requires: rule, title, tactic, technique, severity, types, pattern.
    """
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict):
        data = data.get("rules", [])
    if not isinstance(data, list):
        raise ValueError("Custom rules file must be a JSON array or {'rules': [...]}")
    loaded = []
    for i, r in enumerate(data):
        for k in ("rule", "title", "tactic", "technique", "severity", "types", "pattern"):
            if k not in r:
                raise ValueError(f"Custom rule {i} is missing required key {k!r}")
        if r["tactic"] not in ORDER:
            raise ValueError(f"Custom rule {r['rule']!r}: unknown tactic {r['tactic']!r}")
        if r["severity"] not in ("high", "medium", "low"):
            raise ValueError(f"Custom rule {r['rule']!r}: severity must be high, medium or low")
        loaded.append((
            str(r["rule"]), str(r["title"]), str(r["tactic"]), str(r["technique"]),
            str(r["severity"]), tuple(r["types"]), re.compile(r["pattern"], re.I | re.S),
        ))
    return loaded


def detect_beacons(events: list[Event], case, min_count: int = 8, max_cv: float = 0.20,
                   min_interval: float = 20.0, max_interval: float = 7200.0) -> list[dict]:
    """Identify periodic outbound connections to external destinations (possible C2 beaconing).

    Uses the coefficient of variation (std / mean) of inter-arrival times between consecutive
    connections from the same internal host to the same external destination.
    Known-good destinations are excluded.
    """
    flows: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if (e.type == "network" and e.src_ip and e.dst_ip
                and not is_external(e.src_ip, case)
                and is_external(e.dst_ip, case)
                and not known_good(e.dst_ip, case)):
            flows[(e.src_ip, e.dst_ip)].append(e)

    beacons = []
    for (src, dst), evs in flows.items():
        if len(evs) < min_count:
            continue
        evs_sorted = sorted(evs, key=lambda e: e.ts)
        deltas = [(ts(b) - ts(a)).total_seconds() for a, b in zip(evs_sorted, evs_sorted[1:])]
        deltas = [d for d in deltas if d > 0]
        if len(deltas) < min_count - 1:
            continue
        mean = sum(deltas) / len(deltas)
        if not (min_interval <= mean <= max_interval):
            continue
        variance = sum((d - mean) ** 2 for d in deltas) / len(deltas)
        cv = math.sqrt(variance) / mean if mean else 1.0
        if cv <= max_cv:
            beacons.append({
                "src_ip": src,
                "dst_ip": dst,
                "count": len(evs_sorted),
                "mean_interval_s": round(mean, 1),
                "jitter_cv": round(cv, 3),
                "first": evs_sorted[0].ts,
                "last": evs_sorted[-1].ts,
                "bytes_total": sum(e.bytes_out for e in evs_sorted),
                "events": [e.id for e in evs_sorted[:10]],
            })
    return sorted(beacons, key=lambda b: (b["jitter_cv"], -b["count"]))


def detect_impossible_travel(events: list[Event], case, window_minutes: int = 120) -> list[dict]:
    """Flag users authenticating successfully from two distinct external IPs in a short window."""
    by_user: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if (e.type == "auth_success" and e.user and e.src_ip
                and is_external(e.src_ip, case) and not known_good(e.src_ip, case)):
            by_user[e.user.lower()].append(e)
    hits = []
    seen = set()
    limit = timedelta(minutes=window_minutes)
    for user, evs in by_user.items():
        evs_sorted = sorted(evs, key=lambda e: e.ts)
        for a, b in zip(evs_sorted, evs_sorted[1:]):
            if a.src_ip == b.src_ip:
                continue
            gap = ts(b) - ts(a)
            if gap <= limit:
                key = (user, a.src_ip, b.src_ip)
                if key in seen:
                    continue
                seen.add(key)
                hits.append({
                    "user": a.user,
                    "first_ip": a.src_ip,
                    "second_ip": b.src_ip,
                    "first_host": a.host,
                    "second_host": b.host,
                    "first_time": a.ts,
                    "second_time": b.ts,
                    "gap_minutes": round(gap.total_seconds() / 60, 1),
                    "events": [a.id, b.id],
                })
    return sorted(hits, key=lambda h: (h["first_time"], h["user"]))


PRIVILEGED = re.compile(r"TargetUserName=[^;]*(admins|administrators|backup operators|esx)", re.I)


def ts(e_or_s) -> datetime:
    return datetime.fromisoformat((e_or_s if isinstance(e_or_s, str) else e_or_s.ts).replace("Z", "+00:00"))


def decode_powershell(command: str) -> str:
    m = re.search(r"\s-e(?:nc|ncodedcommand|c)?\s+([A-Za-z0-9+/=]{16,})", command, re.I)
    if not m:
        return ""
    try:
        return base64.b64decode(m[1] + "=" * (-len(m[1]) % 4)).decode("utf-16-le")
    except ValueError:
        return ""


def _describe(e: Event) -> str:
    if decoded := decode_powershell(e.command):
        return f"Decoded command: {decoded}"[:300]
    return (e.command or e.message)[:300]


def _finding(meta, events: list[Event], detail="") -> Finding:
    events = sorted(events, key=lambda e: e.ts)
    return Finding(*meta, events=[e.id for e in events], first=events[0].ts, last=events[-1].ts,
                   hosts=sorted({e.host for e in events}), users=sorted({e.user for e in events if e.user}),
                   detail=detail or _describe(events[0]))


def detect(events: list[Event], case, custom_rules: list[tuple] | None = None) -> list[Finding]:
    out: list[Finding] = []
    groups: dict = defaultdict(list)
    rules = [*TEXT_RULES, *(custom_rules or [])]
    for e in events:
        text = f"{e.process} {e.command} {decode_powershell(e.command)}"
        if e.type in ("file_created", "disk_artifact", "service_installed", "http_request"):
            text += " " + e.message
        for *meta, types, rx in rules:
            if e.type in types and rx.search(text):
                groups[(tuple(meta), e.host)].append(e)
        if e.type in TYPE_RULES:
            groups[(TYPE_RULES[e.type], e.host)].append(e)
        if e.type == "group_add" and PRIVILEGED.search(e.message):
            groups[(("priv-group", "Account added to a privileged group", "Privilege Escalation", "T1098.007", "high"),
                    e.host)].append(e)
        if e.type == "cloud_api" and (meta := API_RULES.get(e.code.lower())):
            if e.extra.get("error"):     # a denied attempt still shows intent
                meta = (meta[0] + "-denied", meta[1] + ": attempted but denied", *meta[2:4], "medium")
            groups[(meta, e.host)].append(e)
    out += [_finding(meta, evs) for (meta, _), evs in groups.items()]

    # Password guessing: many failures from one source, and whether it then got in.
    fails, wins = defaultdict(list), defaultdict(list)
    for e in events:
        if e.src_ip and e.type == "auth_failure":
            fails[(e.src_ip, e.host)].append(e)
        elif e.src_ip and e.type == "auth_success":
            wins[(e.src_ip, e.host)].append(e)
    for (ip, host), fs in fails.items():
        if len(fs) < 10:
            continue
        users = {f.user for f in fs}
        spray = len(users) >= 5 and len(fs) / len(users) < 10
        tech, name = ("T1110.003", "Password spraying") if spray else ("T1110", "Password guessing")
        after = [w for w in wins[(ip, host)] if timedelta(0) <= ts(w) - ts(fs[0]) <= timedelta(days=1)]
        out.append(_finding(
            ("guessing-success" if after else "guessing", f"{name}{' followed by a successful login' if after else ', no success seen'}",
             "Credential Access", tech, "high" if after else "low"), fs + after[:1],
            f"{len(fs)} failures across {len(users)} account(s) from {ip}"
            + (f", then a login as {after[0].user} at {after[0].ts}" if after else "")))

    # Interactive access between internal machines by accounts also seen in high-severity findings.
    bad_users = {u.lower() for f in out if f.severity == "high" for u in f.users} - {"system", "local service", "network service"}
    # Only after trouble starts, so an administrator's routine logins are not drawn into the timeline.
    onset = min((f.first for f in out if f.severity == "high"), default="9")
    lateral = defaultdict(list)
    for e in events:
        if e.type != "auth_success" or e.ts < onset or not e.src_ip or is_external(e.src_ip, case) or e.user.lower() not in bad_users:
            continue
        if e.kind in ("linux", "esxi"):
            lateral[("T1021.004", "SSH or host login between internal systems", e.host)].append(e)
        elif e.kind == "windows" and (e.extra.get("LogonType") == "10" or e.code == "21"):
            lateral[("T1021.001", "Remote Desktop between internal systems", e.host)].append(e)
    out += [_finding((f"lateral-{t}", title, "Lateral Movement", t, "medium"), evs,
                     f"{len(evs)} login(s) from {', '.join(sorted({e.src_ip for e in evs}))}")
            for (t, title, _), evs in lateral.items()]

    # Kerberoasting: one account asking for many RC4 service tickets quickly.
    tgs = defaultdict(list)
    for e in events:
        if e.type == "kerberos_tgs" and e.extra.get("TicketEncryptionType", "").lower() == "0x17":
            tgs[e.user].append(e)
    for user, evs in tgs.items():
        if len({e.extra.get("ServiceName") for e in evs}) >= 5:
            out.append(_finding(("kerberoast", "Many RC4 service tickets requested", "Credential Access",
                                 "T1558.003", "high"), evs, f"{len(evs)} RC4 tickets requested by {user}"))

    # Periodic C2 beaconing to external non-known-good addresses.
    for b in detect_beacons(events, case):
        out.append(Finding(
            rule="beaconing",
            title="Periodic outbound connections (possible C2 beacon)",
            tactic="Command and Control",
            technique="T1071",
            severity="medium",
            events=b["events"],
            first=b["first"],
            last=b["last"],
            hosts=[b["src_ip"]],
            users=[],
            detail=f"{b['count']} flows {b['src_ip']} -> {b['dst_ip']} every ~{b['mean_interval_s']}s (jitter CV {b['jitter_cv']})",
        ))

    # Impossible travel: same account logging in from multiple external IPs rapidly.
    for h in detect_impossible_travel(events, case):
        out.append(Finding(
            rule="impossible-travel",
            title="Rapid logins from distinct external addresses",
            tactic="Initial Access",
            technique="T1078",
            severity="medium",
            events=h["events"],
            first=h["first_time"],
            last=h["second_time"],
            hosts=sorted({h["first_host"], h["second_host"]}),
            users=[h["user"]],
            detail=f"{h['user']} logged in from {h['first_ip']} and {h['second_ip']} within {h['gap_minutes']} min",
        ))

    out.sort(key=lambda f: (f.first, ORDER.index(f.tactic)))
    for i, f in enumerate(out, 1):
        f.id = f"F{i:02d}"
    return out
