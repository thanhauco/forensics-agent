"""Case folder, evidence intake and chain of custody.

Originals are only ever opened for reading. Each item is hashed, copied, and the
copy re-hashed. Every action lands in custody.jsonl, where each entry includes the
hash of the one before it, so an edit or deletion in the middle is detectable.
(Someone who can rewrite the whole file can rebuild the chain: record the head hash
printed by `verify` somewhere else, such as the signed custody form.)
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class Case:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.meta_path = self.root / "case.json"
        self.custody_path = self.root / "custody.jsonl"
        self.db_path = self.root / "events.db"
        self.out = self.root / "output"
        if not self.meta_path.exists():
            raise SystemExit(f"No case at {self.root}. Run: forensics-agent init {self.root} ...")
        self.meta = json.loads(self.meta_path.read_text())

    @classmethod
    def create(cls, root, case_id, customer, analyst, internal_nets=None, known_good=None) -> "Case":
        root = Path(root)
        if (root / "case.json").exists():
            raise SystemExit(f"A case already exists at {root}")
        (root / "evidence").mkdir(parents=True, exist_ok=True)
        (root / "output").mkdir(exist_ok=True)
        (root / "case.json").write_text(json.dumps({
            "case_id": case_id, "customer": customer, "analyst": analyst, "created": now(),
            # Extra ranges to treat as the customer's own, on top of RFC 1918.
            "internal_nets": internal_nets or [],
            # Destinations the customer has confirmed as legitimate, with the reason.
            "known_good": known_good or {},
            "exfil_threshold_bytes": 1_000_000_000,
            "evidence": [],
        }, indent=2))
        case = cls(root)
        case.log("case_created", case_id=case_id)
        return case

    def save(self) -> None:
        self.meta_path.write_text(json.dumps(self.meta, indent=2))

    # --- custody -----------------------------------------------------------
    def _entries(self) -> list[dict]:
        if not self.custody_path.exists():
            return []
        return [json.loads(x) for x in self.custody_path.read_text().splitlines() if x.strip()]

    @staticmethod
    def _digest(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def log(self, action: str, **detail) -> None:
        entries = self._entries()
        entry = {"seq": len(entries) + 1, "time": now(), "by": self.meta["analyst"],
                 "os_user": getpass.getuser(), "action": action, "detail": detail,
                 "prev": entries[-1]["hash"] if entries else "0" * 64}
        entry["hash"] = self._digest(entry)
        with open(self.custody_path, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def add_evidence(self, src, kind, host, tz="+00:00", year=None, note="") -> dict:
        src = Path(src)
        if not src.is_file():
            raise SystemExit(f"Not a file: {src}")
        digest = sha256(src)
        for e in self.meta["evidence"]:
            if e["sha256"] == digest and e["host"] == host:
                raise SystemExit(f"Already in the case as {e['id']}: {src.name}")
        eid = f"EV{len(self.meta['evidence']) + 1:03d}"
        dest = self.root / "evidence" / f"{eid}_{src.name}"
        shutil.copy2(src, dest)
        if sha256(dest) != digest:
            dest.unlink()
            raise SystemExit(f"Copy of {src} does not match the original. Nothing was added.")
        os.chmod(dest, 0o444)
        item = {"id": eid, "name": src.name, "path": str(dest.relative_to(self.root)), "kind": kind,
                "host": host, "tz": tz, "year": year, "size": src.stat().st_size,
                "sha256": digest, "added": now(), "note": note}
        self.meta["evidence"].append(item)
        self.save()
        self.log("evidence_added", id=eid, original=str(src.resolve()), sha256=digest,
                 size=item["size"], kind=kind, host=host)
        return item

    def verify(self) -> tuple[list[str], str]:
        """Returns (problems, head hash of the custody log)."""
        problems, prev = [], "0" * 64
        entries = self._entries()
        for i, e in enumerate(entries, 1):
            if e["prev"] != prev or e["hash"] != self._digest(e) or e["seq"] != i:
                problems.append(f"custody log broken at entry {i}")
                break
            prev = e["hash"]
        logged = {e["detail"]["id"]: e["detail"]["sha256"] for e in entries if e["action"] == "evidence_added"}
        for item in self.meta["evidence"]:
            p = self.root / item["path"]
            if not p.exists():
                problems.append(f"{item['id']} is missing: {item['name']}")
            elif sha256(p) != logged.get(item["id"]):
                problems.append(f"{item['id']} does not match its intake hash: {item['name']}")
        return problems, prev

    def package(self, dest: Path) -> Path:
        """Zip of evidence, custody log and outputs, with a hash manifest, for customer retention."""
        problems, _ = self.verify()
        if problems:
            raise SystemExit("Not packaged, integrity check failed:\n  " + "\n  ".join(problems))
        self.log("case_packaged", file=str(dest))
        files = [p for p in sorted(self.root.rglob("*"))
                 if p.is_file() and p.resolve() != dest.resolve() and p != self.db_path]
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
            manifest = []
            for p in files:
                rel = p.relative_to(self.root).as_posix()
                z.write(p, rel)
                manifest.append(f"{sha256(p)}  {rel}")
            z.writestr("SHA256SUMS", "\n".join(manifest) + "\n")
        return dest
