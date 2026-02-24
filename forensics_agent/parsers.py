"""Turn raw logs into one normalised event shape, always in UTC.

Every event keeps its evidence ID, line or record number, and raw text, so any
statement in the report can be traced back to the original artefact.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator


@dataclass
class Event:
    ts: str
    host: str
    kind: str                 # evidence type the event came from
    type: str                 # normalised type, e.g. auth_success
    evidence: str             # EV001
    record: int               # line or record number inside the evidence item
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    process: str = ""
    command: str = ""
    code: str = ""            # vendor event ID or API name
    bytes_out: int = 0
    message: str = ""
    raw: str = ""
    extra: dict = field(default_factory=dict)
    id: str = ""

    def finish(self) -> "Event":
        self.id = "ev-" + hashlib.sha256(f"{self.evidence}:{self.record}:{self.raw}".encode()).hexdigest()[:10]
        return self

    def as_dict(self) -> dict:
        return asdict(self)


def utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_tz(s: str | None) -> timezone:
    m = re.fullmatch(r"([+-])(\d\d):?(\d\d)", (s or "+00:00").strip())
    if not m:
        raise ValueError(f"Time zone must look like +00:00 or -0500, not {s!r}")
    delta = timedelta(hours=int(m[2]), minutes=int(m[3]))
    return timezone(-delta if m[1] == "-" else delta)


def iso(s: str, default_tz=timezone.utc) -> str:
    s = re.sub(r"(\.\d{6})\d+", r"\1", s.strip().replace("Z", "+00:00"))
    dt = datetime.fromisoformat(s)
    return utc(dt if dt.tzinfo else dt.replace(tzinfo=default_tz))


def clean_ip(s) -> str:
    s = str(s or "").strip()
    if s in ("-", "::1", "127.0.0.1", "LOCAL"):
        return ""
    s = s.removeprefix("::ffff:")
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+)(:\d+)?", s)
    if m:
        return m[1]
    m = re.fullmatch(r"\[([0-9a-fA-F:]+)\](:\d+)?", s)
    if m:
        return m[1]
    return s if re.fullmatch(r"[0-9a-fA-F:]+", s) and ":" in s else ""


def _open(path: Path):
    return gzip.open(path, "rt", errors="replace") if path.suffix == ".gz" else open(path, errors="replace")


def _json_records(path: Path, *keys) -> Iterator[dict]:
    """A JSON array, an object wrapping one, or one JSON object per line."""
    with _open(path) as f:
        text = f.read()
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        for line in text.splitlines():
            if line.strip():
                yield json.loads(line)
        return
    if isinstance(doc, dict):
        for k in keys:
            if isinstance(doc.get(k), list):
                doc = doc[k]
                break
        else:
            doc = [doc]
    yield from doc


# --- Windows -----------------------------------------------------------------
WIN = {
    ("Security", 4624): "auth_success", ("Security", 4625): "auth_failure",
    ("Security", 4688): "process", ("Security", 1102): "log_cleared", ("System", 104): "log_cleared",
    ("Security", 4720): "account_created", ("Security", 4728): "group_add", ("Security", 4732): "group_add",
    ("Security", 4756): "group_add", ("Security", 4698): "task_created", ("Security", 4769): "kerberos_tgs",
    ("Security", 5140): "share_access", ("Security", 5145): "share_access", ("System", 7045): "service_installed",
    ("Microsoft-Windows-Sysmon/Operational", 1): "process",
    ("Microsoft-Windows-Sysmon/Operational", 3): "network",
    ("Microsoft-Windows-Sysmon/Operational", 11): "file_created",
    ("Microsoft-Windows-PowerShell/Operational", 4104): "script",
    ("Microsoft-Windows-Windows Defender/Operational", 5001): "defender_disabled",
    ("Microsoft-Windows-Windows Defender/Operational", 1116): "malware_detected",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", 21): "auth_success",
}


def _windows_event(doc: dict, item: dict, n: int, raw: str) -> Event:
    sysm = doc["Event"]["System"]
    eid = sysm["EventID"]
    eid = int(eid["#text"] if isinstance(eid, dict) else eid)
    ch = sysm.get("Channel", "")
    data = doc["Event"].get("EventData") or doc["Event"].get("UserData") or {}
    if len(data) == 1 and isinstance(next(iter(data.values())), dict):
        data = next(iter(data.values()))
    data = {k: v for k, v in data.items() if not k.startswith("#")}
    etype = WIN.get((ch, eid), "windows_event")
    # In process and account events the actor is Subject; in logons the account is Target.
    user = (data.get("TargetUserName") if etype in ("auth_success", "auth_failure")
            else data.get("SubjectUserName")) or data.get("User") or data.get("TargetUserName") or ""
    return Event(
        ts=iso(sysm["TimeCreated"]["#attributes"]["SystemTime"]),
        host=sysm.get("Computer") or item["host"], kind="windows", type=etype, evidence=item["id"], record=n,
        user=str(user).split("\\")[-1].split("@")[0],
        src_ip=clean_ip(data.get("IpAddress") or data.get("SourceIp") or data.get("Address")),
        dst_ip=clean_ip(data.get("DestinationIp")),
        process=str(data.get("NewProcessName") or data.get("Image") or data.get("ServiceName") or ""),
        command=str(data.get("CommandLine") or data.get("ScriptBlockText") or data.get("ImagePath")
                    or data.get("TaskContent") or ""),
        code=str(eid),
        message="; ".join(f"{k}={v}" for k, v in data.items() if v not in (None, "", "-"))[:1500],
        raw=raw, extra={"channel": ch, **{k: str(v)[:500] for k, v in data.items()}},
    ).finish()


def windows(path, item):
    if path.suffix.lower() == ".evtx":
        try:
            from evtx import PyEvtxParser
        except ImportError:
            raise SystemExit("Reading .evtx needs: pip install evtx")
        for r in PyEvtxParser(str(path)).records_json():
            yield _windows_event(json.loads(r["data"]), item, r["event_record_id"], r["data"])
    else:
        for n, doc in enumerate(_json_records(path), 1):
            yield _windows_event(doc, item, n, json.dumps(doc))


# --- Linux and ESXi ------------------------------------------------------------
SYSLOG = re.compile(r"^(?:<\d+>)?(?P<ts>[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+(?P<rest>.*)$")
PROC = re.compile(r"(?P<proc>[\w.\-/()]+)\[(?P<pid>\d+)\]:\s*(?P<msg>.*)$")
ACCEPT = re.compile(r"Accepted (?P<how>\S+) for (?P<user>\S+) from (?P<ip>\S+)")
FAIL = re.compile(r"(?:Failed \S+ for (?:invalid user )?|authentication failure for )(?P<user>\S+) from (?P<ip>\S+)")
SUDO = re.compile(r"(?P<user>\S+) : .*?COMMAND=(?P<cmd>.*)$")
SHELL = re.compile(r"^\[(?P<user>[^\]]+)\]:\s*(?P<cmd>.*)$")
ESXI_LOGIN = re.compile(r"User (?P<user>\S+)@(?P<ip>[\d.]+) logged in")


def syslog(path, item):
    tz, kind = parse_tz(item["tz"]), item["kind"]
    year, last = item.get("year"), None
    with _open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            m = SYSLOG.match(line)
            if not m:
                continue
            if m["ts"][0].isdigit():
                ts = iso(m["ts"], tz)
            else:
                if not year:
                    raise SystemExit(f"{item['name']} has no year in its timestamps. Set the year for this item.")
                dt = datetime.strptime(f"{year} {re.sub(' +', ' ', m['ts'])}", "%Y %b %d %H:%M:%S")
                if last and dt < last - timedelta(days=180):   # log runs over New Year
                    year += 1
                    dt = dt.replace(year=year)
                last = dt
                ts = utc(dt.replace(tzinfo=tz))
            p = PROC.search(m["rest"])
            proc, msg = (p["proc"], p["msg"]) if p else ("", m["rest"])
            e = Event(ts=ts, host=item["host"], kind=kind, type="syslog", evidence=item["id"], record=n,
                      process=proc, message=msg, raw=line)
            if a := ACCEPT.search(msg):
                e.type, e.user, e.src_ip, e.extra = "auth_success", a["user"], clean_ip(a["ip"]), {"method": a["how"]}
            elif a := FAIL.search(msg):
                e.type, e.user, e.src_ip = "auth_failure", a["user"], clean_ip(a["ip"])
            elif a := ESXI_LOGIN.search(msg):
                e.type, e.user, e.src_ip = "auth_success", a["user"], clean_ip(a["ip"])
            elif a := SUDO.search(msg):
                e.type, e.user, e.command = "process", a["user"], a["cmd"]
            elif "shell" in proc.lower() and (a := SHELL.match(msg)):
                e.type, e.user, e.command = "process", a["user"], a["cmd"]
            elif re.search(r"SSH.{0,30}(enabled|has been started)", msg, re.I):
                e.type = "ssh_enabled"
            elif re.search(r"new user: name=", msg):
                e.type, e.user = "account_created", re.search(r"name=([^,\s]+)", msg)[1]
            yield e.finish()


# --- Firewall (FortiGate key=value) ----------------------------------------------
KV = re.compile(r'([\w\-]+)=("(?:[^"\\]|\\.)*"|\S+)')


def fortigate(path, item):
    default = parse_tz(item["tz"])
    with _open(path) as f:
        for n, line in enumerate(f, 1):
            d = {k: v.strip('"') for k, v in KV.findall(line)}
            if "date" not in d or "time" not in d:
                continue
            ts = iso(f"{d['date']}T{d['time']}", parse_tz(d["tz"]) if "tz" in d else default)
            action, sub, etype = d.get("action", ""), d.get("subtype", ""), "firewall_event"
            if d.get("type") == "traffic":
                etype = "network"
            elif sub == "vpn" and action == "tunnel-up":
                etype = "auth_success"
            elif sub == "vpn" and action == "ssl-login-fail":
                etype = "auth_failure"
            elif d.get("type") == "event" and action in ("Add", "Edit", "Delete"):
                etype = "firewall_config"
            yield Event(
                ts=ts, host=d.get("devname") or item["host"], kind="firewall", type=etype, evidence=item["id"], record=n,
                user=d.get("user", ""), src_ip=clean_ip(d.get("remip") or d.get("srcip")),
                dst_ip=clean_ip(d.get("dstip")), code=d.get("logid", ""), bytes_out=int(d.get("sentbyte") or 0),
                message=" ".join(x for x in (d.get("logdesc"), d.get("msg"), action, d.get("app"), d.get("hostname")) if x),
                raw=line.rstrip("\n"), extra=d).finish()


# --- Cloud -----------------------------------------------------------------------
def gcp_audit(path, item):
    """GCP Cloud Audit Logs (JSON array, {"entries": [...]}, or JSONL)."""
    for n, d in enumerate(_json_records(path, "entries", "items"), 1):
        proto = d.get("protoPayload") or {}
        auth = proto.get("authenticationInfo") or {}
        req_meta = proto.get("requestMetadata") or {}
        method = proto.get("methodName") or d.get("logName", "")
        status = proto.get("status") or {}
        err = status.get("message") or (str(status.get("code")) if status.get("code") else "")
        ts_raw = d.get("timestamp") or d.get("receiveTimestamp")
        if not ts_raw:
            continue
        user = auth.get("principalEmail") or auth.get("serviceAccountKeyName") or ""
        src_ip = clean_ip(req_meta.get("callerIp"))
        resource = (d.get("resource") or {}).get("labels") or {}
        params = proto.get("request") or {}
        etype = "cloud_api"
        low = method.lower()
        if "login" in low or "sign" in low:
            etype = "auth_failure" if err else "auth_success"
        yield Event(
            ts=iso(ts_raw), host=resource.get("project_id") or item["host"], kind="gcp", type=etype,
            evidence=item["id"], record=n, user=user, src_ip=src_ip, code=method,
            message=f"{method}{' FAILED ' + err if err else ''} {json.dumps(params)[:600]}",
            raw=json.dumps(d),
            extra={"error": err, "agent": req_meta.get("callerSuppliedUserAgent", ""),
                   "resource": proto.get("resourceName", "")},
        ).finish()


def paloalto(path, item):
    """Palo Alto PAN-OS traffic, threat, or system CSV logs."""
    default = parse_tz(item["tz"])
    with _open(path) as f:
        reader = csv.reader(f)
        for n, row in enumerate(reader, 1):
            if not row or len(row) < 10:
                continue
            # Skip optional header row
            if n == 1 and row[0].strip().lower() in ("domain", "receive time", "future_use"):
                continue
            # Standard PAN-OS CSV columns: 1=receive_time, 3=type, 4=subtype, 6=generated_time,
            # 7=src, 8=dst, 12=src_user, 14=app, 28/29/30=action/bytes
            log_type = row[3].strip().upper() if len(row) > 3 else ""
            if log_type not in ("TRAFFIC", "THREAT", "SYSTEM", "CONFIG", "GLOBALPROTECT"):
                # Support dict-style CSV exported with fewer columns via fallback skip
                continue
            ts_raw = (row[6] if len(row) > 6 and row[6].strip() else row[1]).strip()
            if not ts_raw:
                continue
            ts = iso(ts_raw.replace("/", "-").replace(" ", "T"), default)
            subtype = row[4].strip().lower() if len(row) > 4 else ""
            src = clean_ip(row[7]) if len(row) > 7 else ""
            dst = clean_ip(row[8]) if len(row) > 8 else ""
            user = row[12].strip() if len(row) > 12 else ""
            app = row[14].strip() if len(row) > 14 else ""
            action = row[30].strip().lower() if len(row) > 30 else ""
            bytes_out = 0
            if len(row) > 32 and row[32].strip().isdigit():
                bytes_out = int(row[32].strip())
            elif len(row) > 31 and row[31].strip().isdigit():
                bytes_out = int(row[31].strip())
            etype = "firewall_event"
            if log_type == "TRAFFIC":
                etype = "network"
            elif log_type == "CONFIG":
                etype = "firewall_config"
            elif log_type == "GLOBALPROTECT":
                if "login" in subtype or "auth" in subtype:
                    etype = "auth_failure" if "fail" in action or "deny" in action else "auth_success"
            elif log_type == "THREAT":
                etype = "malware_detected" if subtype in ("virus", "spyware", "vulnerability") else "firewall_event"
            msg = " ".join(x for x in (log_type, subtype, action, app, row[32] if log_type != "TRAFFIC" and len(row) > 32 else "") if x)
            yield Event(
                ts=ts, host=item["host"], kind="firewall", type=etype, evidence=item["id"], record=n,
                user=user.split("\\")[-1], src_ip=src, dst_ip=dst, code=f"{log_type}/{subtype}",
                bytes_out=bytes_out, message=msg[:1500], raw=",".join(row),
                extra={"subtype": subtype, "action": action, "app": app},
            ).finish()


WEB_LOG = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def web_access(path, item):
    """Apache or Nginx combined/common HTTP access logs."""
    default = parse_tz(item["tz"])
    with _open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            m = WEB_LOG.match(line)
            if not m:
                continue
            dt = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z") if ("+" in m["ts"] or " -" in m["ts"]) \
                else datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S").replace(tzinfo=default)
            status = m["status"]
            size_b = int(m["bytes"]) if m["bytes"].isdigit() else 0
            user = "" if m["user"] == "-" else m["user"]
            req = f"{m['method']} {m['path']} -> {status}"
            yield Event(
                ts=utc(dt), host=item["host"], kind="web", type="http_request", evidence=item["id"], record=n,
                user=user, src_ip=clean_ip(m["ip"]), code=status, bytes_out=size_b,
                message=req[:1500], command=m["path"][:1000], raw=line,
                extra={"method": m["method"], "path": m["path"], "status": status,
                       "referer": m["ref"] or "", "user_agent": m["ua"] or ""},
            ).finish()


def cloudtrail(path, item):
    for n, d in enumerate(_json_records(path, "Records"), 1):
        ident, name = d.get("userIdentity") or {}, d.get("eventName", "")
        user = ident.get("userName") or (ident.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName") \
            or ident.get("arn", "")
        failed, etype = d.get("errorCode"), "cloud_api"
        if name == "ConsoleLogin":
            ok = (d.get("responseElements") or {}).get("ConsoleLogin") == "Success"
            etype = "auth_success" if ok else "auth_failure"
        add = d.get("additionalEventData") or {}
        yield Event(
            ts=iso(d["eventTime"]), host=item["host"], kind="aws", type=etype, evidence=item["id"], record=n, user=user,
            src_ip=clean_ip(d.get("sourceIPAddress")), code=name,
            bytes_out=int(add.get("bytesTransferredOut") or 0) if name == "GetObject" else 0,
            message=f"{name}{' FAILED ' + failed if failed else ''} "
                    f"{json.dumps(d.get('requestParameters') or {})[:600]}",
            raw=json.dumps(d),
            extra={"error": failed or "", "key": ident.get("accessKeyId", ""), "agent": d.get("userAgent", ""),
                   "mfa": add.get("MFAUsed", ""), "bucket": (d.get("requestParameters") or {}).get("bucketName", "")},
        ).finish()


def entra_signin(path, item):
    for n, d in enumerate(_json_records(path, "value"), 1):
        err = (d.get("status") or {}).get("errorCode", 0)
        yield Event(
            ts=iso(d["createdDateTime"]), host=item["host"], kind="entra", evidence=item["id"], record=n,
            type="auth_failure" if err else "auth_success", user=d.get("userPrincipalName", ""),
            src_ip=clean_ip(d.get("ipAddress")), code=str(err),
            message=f"Sign-in to {d.get('appDisplayName', '')} ({d.get('authenticationRequirement', '')}) "
                    f"{(d.get('status') or {}).get('failureReason', '')}",
            raw=json.dumps(d), extra={"mfa": d.get("authenticationRequirement", "")}).finish()


def azure_activity(path, item):
    for n, d in enumerate(_json_records(path, "value", "records"), 1):
        op = d.get("operationName") or ""
        op = op.get("value", "") if isinstance(op, dict) else op
        http = d.get("httpRequest") or {}
        yield Event(
            ts=iso(d.get("eventTimestamp") or d["time"]), host=item["host"], kind="azure", type="cloud_api",
            evidence=item["id"], record=n, user=d.get("caller") or "",
            src_ip=clean_ip(d.get("callerIpAddress") or http.get("clientIpAddress")), code=op,
            message=f"{op} {d.get('resourceId', '')}", raw=json.dumps(d)).finish()


def m365_audit(path, item):
    for n, d in enumerate(_json_records(path, "value"), 1):
        if isinstance(d.get("AuditData"), str):
            d = json.loads(d["AuditData"])
        yield Event(
            ts=iso(d["CreationTime"]), host=item["host"], kind="m365", type="cloud_api", evidence=item["id"], record=n,
            user=d.get("UserId", ""), src_ip=clean_ip(d.get("ClientIP") or d.get("ClientIPAddress")),
            code=d.get("Operation", ""), message=f"{d.get('Operation')} {d.get('ObjectId', '')} "
                                                 f"{json.dumps(d.get('Parameters') or [])[:600]}",
            raw=json.dumps(d)).finish()


# --- Disk timeline exported from Plaso / Timesketch ---------------------------------
def timeline(path, item):
    """CSV or JSONL with datetime, timestamp_desc and message columns."""
    if ".csv" in path.name.lower():
        with _open(path) as f:
            rows = list(csv.DictReader(f))
    else:
        rows = _json_records(path)
    for n, d in enumerate(rows, 1):
        yield Event(
            ts=iso(d["datetime"], parse_tz(item["tz"])), host=d.get("hostname") or item["host"], kind="disk",
            type="disk_artifact", evidence=item["id"], record=n, user=d.get("username") or "",
            process=d.get("filename") or "", code=d.get("data_type") or "",
            message=f"[{d.get('timestamp_desc', '')}] {d.get('message', '')}"[:1500],
            raw=json.dumps(d), extra={"sha256": d.get("sha256_hash") or ""}).finish()


PARSERS = {"windows": windows, "linux": syslog, "esxi": syslog, "fortigate": fortigate, "paloalto": paloalto,
           "web_access": web_access, "cloudtrail": cloudtrail, "gcp_audit": gcp_audit,
           "entra_signin": entra_signin, "azure_activity": azure_activity, "m365_audit": m365_audit,
           "timeline": timeline}
# Kept, hashed and listed in the report, but not parsed into events.
STORE_ONLY = ("disk_image", "memory_image", "other")
