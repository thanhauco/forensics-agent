"""Turn raw logs into one normalised event shape, always in UTC.

Every event keeps its evidence ID, line or record number, and raw text, so any
statement in the report can be traced back to the original artefact.
"""
from __future__ import annotations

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
