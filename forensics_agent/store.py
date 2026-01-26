"""SQLite event store."""
from __future__ import annotations

import json
import sqlite3

from .parsers import PARSERS, Event

COLS = ["id", "ts", "host", "kind", "type", "evidence", "record", "user", "src_ip", "dst_ip", "process",
        "command", "code", "bytes_out", "message", "raw", "extra"]


def _row(r) -> Event:
    d = dict(r)
    d["extra"] = json.loads(d["extra"])
    return Event(**d)


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row

    def rebuild(self, case) -> dict[str, int]:
        self.db.executescript(
            "DROP TABLE IF EXISTS events; CREATE TABLE events (id TEXT PRIMARY KEY, ts TEXT, host TEXT, kind TEXT, "
            "type TEXT, evidence TEXT, record INT, user TEXT, src_ip TEXT, dst_ip TEXT, process TEXT, command TEXT, "
            "code TEXT, bytes_out INT, message TEXT, raw TEXT, extra TEXT); CREATE INDEX i_ts ON events(ts);")
        counts = {}
        for item in case.meta["evidence"]:
            if item["kind"] not in PARSERS:
                continue
            batch = [[json.dumps(d[c]) if c == "extra" else d[c] for c in COLS]
                     for d in (e.as_dict() for e in PARSERS[item["kind"]](case.root / item["path"], item))]
            self.db.executemany(f"INSERT OR IGNORE INTO events VALUES ({','.join('?' * len(COLS))})", batch)
            counts[item["id"]] = len(batch)
        self.db.commit()
        return counts

    def all(self) -> list[Event]:
        return [_row(r) for r in self.db.execute("SELECT * FROM events ORDER BY ts, evidence, record")]

    def get(self, eid: str) -> Event | None:
        r = self.db.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
        return _row(r) if r else None

    def search(self, text="", host="", user="", ip="", type="", kind="", start="", end="", limit=50, offset=0):
        where, args = ["1=1"], []
        for term in text.split():
            where.append("(message LIKE ? OR command LIKE ? OR process LIKE ? OR code LIKE ?)")
            args += [f"%{term}%"] * 4
        for col, val in (("host", host), ("user", user)):
            if val:
                where.append(f"{col} LIKE ?")
                args.append(f"%{val}%")
        for col, val in (("type", type), ("kind", kind)):
            if val:
                where.append(f"{col} = ?")
                args.append(val)
        if ip:
            where.append("(src_ip = ? OR dst_ip = ? OR raw LIKE ?)")
            args += [ip, ip, f"%{ip}%"]
        if start:
            where.append("ts >= ?")
            args.append(start)
        if end:
            where.append("ts <= ?")
            args.append(end)
        sql = " AND ".join(where)
        total = self.db.execute(f"SELECT COUNT(*) FROM events WHERE {sql}", args).fetchone()[0]
        rows = self.db.execute(f"SELECT * FROM events WHERE {sql} ORDER BY ts LIMIT ? OFFSET ?",
                               [*args, limit, offset])
        return total, [_row(r) for r in rows]

    def coverage(self) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT evidence, host, kind, COUNT(*) events, MIN(ts) first, MAX(ts) last FROM events "
            "GROUP BY evidence, host, kind ORDER BY evidence, host")]
