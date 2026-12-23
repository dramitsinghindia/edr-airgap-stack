"""Tamper-evident audit log (spec 8.4).

Each record is one JSON line holding the SHA-256 of the previous line, so deleting,
reordering or editing any record breaks the chain from that point on.
"""
from __future__ import annotations

import csv
import getpass
import hashlib
import io
import json
import os
import socket
from datetime import datetime, timezone
from pathlib import Path

from .errors import VerificationError

GENESIS = "0" * 64


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _last_hash(path: Path) -> str:
    if not path.exists() or path.stat().st_size == 0:
        return GENESIS
    with open(path, "rb") as f:
        last = b""
        for line in f:
            if line.strip():
                last = line.rstrip(b"\n")
    return hashlib.sha256(last).hexdigest()


def record(path: os.PathLike, action: str, **details) -> dict:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": _now(),
        "host": socket.gethostname(),
        "user": os.environ.get("SUDO_USER") or getpass.getuser(),
        "action": action,
        "details": details,
        "prev": _last_hash(path),
    }
    line = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    with open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())
    return entry


def verify(path: os.PathLike) -> int:
    """Return the number of records; raise VerificationError at the first broken link."""
    path = Path(path)
    prev = GENESIS
    n = 0
    with open(path, "rb") as f:
        for lineno, raw in enumerate(f, 1):
            raw = raw.rstrip(b"\n")
            if not raw:
                continue
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise VerificationError(f"audit line {lineno}: not JSON") from exc
            if entry.get("prev") != prev:
                raise VerificationError(f"audit chain broken at line {lineno}")
            prev = hashlib.sha256(raw).hexdigest()
            n += 1
    return n


def export_csv(path: os.PathLike) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["ts", "host", "user", "action", "details"])
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                e = json.loads(line)
                w.writerow([e["ts"], e["host"], e["user"], e["action"], json.dumps(e["details"], sort_keys=True)])
    return out.getvalue()
