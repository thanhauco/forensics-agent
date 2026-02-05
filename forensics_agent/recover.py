"""Recovery helpers: carve files out of raw images, and map which parts of a file are encrypted.

Many ransomware families encrypt large files only in part. An entropy map of a VMDK or
database shows whether readable regions remain, which decides if recovery is worth trying.
Work on a copy or a write-blocked image, never on the live disk.
"""
from __future__ import annotations

import hashlib
import math
import mmap
from collections import Counter
from pathlib import Path

#        ext      header                      footer                 bytes after footer, max size
SIGS = [("jpg",   b"\xff\xd8\xff",            b"\xff\xd9",           0, 30 << 20),
        ("png",   b"\x89PNG\r\n\x1a\n",       b"IEND\xaeB`\x82",     0, 50 << 20),
        ("pdf",   b"%PDF-",                   b"%%EOF",              2, 200 << 20),
        ("zip",   b"PK\x03\x04",              b"PK\x05\x06",        18, 500 << 20),   # also docx, xlsx, pptx
        ("evtx",  b"ElfFile\x00",             None,                  0, 20 << 20),
        ("sqlite", b"SQLite format 3\x00",    None,                  0, 50 << 20)]


def _evtx_size(m, off):
    return 4096 + 65536 * max(1, int.from_bytes(m[off + 42:off + 44], "little"))


def _sqlite_size(m, off):
    page = int.from_bytes(m[off + 16:off + 18], "big") or 0
    return (65536 if page == 1 else page) * int.from_bytes(m[off + 28:off + 32], "big")


def carve(image: Path, out: Path, limit: int = 1000) -> list[dict]:
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(image, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for ext, head, foot, tail, cap in SIGS:
            pos = 0
            while len(rows) < limit and (off := m.find(head, pos)) != -1:
                if foot:
                    end = m.find(foot, off + len(head), min(len(m), off + cap))
                    if end == -1:
                        pos = off + 1
                        continue
                    end += len(foot) + tail
                else:
                    n = _evtx_size(m, off) if ext == "evtx" else _sqlite_size(m, off)
                    if not 0 < n <= cap:
                        pos = off + 1
                        continue
                    end = off + n
                data = m[off:min(end, len(m))]
                name = f"{off:012x}.{ext}"
                (out / name).write_bytes(data)
                rows.append({"file": name, "offset": off, "size": len(data), "cut_short": end > len(m),
                             "sha256": hashlib.sha256(data).hexdigest()})
                pos = off + max(len(data), 1)
    return rows


def entropy(b: bytes) -> float:
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values()) if n else 0.0


def entropy_map(path: Path, block: int = 65536) -> dict:
    """Share of blocks that look encrypted (or compressed: entropy alone cannot tell them apart)."""
    if block < 16384:
        raise ValueError("Blocks under 16384 bytes give unreliable entropy")
    regions, total, high = [], 0, 0
    with open(path, "rb") as f:
        while chunk := f.read(block):
            kind = "random" if entropy(chunk) > 7.95 else "empty" if not any(chunk) else "readable"
            if len(chunk) < 16384 and kind != "empty":
                kind = regions[-1]["kind"] if regions else "readable"
            start = total
            total += len(chunk)
            high += len(chunk) if kind == "random" else 0
            if regions and regions[-1]["kind"] == kind:
                regions[-1]["end"] = total
            else:
                regions.append({"kind": kind, "start": start, "end": total})
    share = high / total if total else 0
    return {"file": path.name, "size": total, "random_share": round(share, 4), "regions": regions,
            "reading": "mostly readable" if share < 0.05 else
                       "partly encrypted or compressed; readable regions remain" if share < 0.95 else
                       "fully encrypted or compressed"}
