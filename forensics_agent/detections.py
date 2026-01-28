"""Detection rules. Each hit is a lead for an analyst, tied to the events behind it.

Technique IDs follow ATT&CK Enterprise v20. Older references will show some of these
as T1562.* or T1070.001, which ATT&CK has since revoked.
"""
from __future__ import annotations

import base64
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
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
}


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


def detect(events: list[Event], case) -> list[Finding]:
    out: list[Finding] = []
    groups: dict = defaultdict(list)
    for e in events:
        text = f"{e.process} {e.command} {decode_powershell(e.command)}"
        if e.type in ("file_created", "disk_artifact", "service_installed"):
            text += " " + e.message
        for *meta, types, rx in TEXT_RULES:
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

    out.sort(key=lambda f: (f.first, ORDER.index(f.tactic)))
    for i, f in enumerate(out, 1):
        f.id = f"F{i:02d}"
    return out
