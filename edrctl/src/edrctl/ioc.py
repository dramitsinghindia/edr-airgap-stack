"""Offline IOC import (spec 3.13, 5.7, 7.7): STIX 2.x bundles, OpenIOC 1.x files and CSV.

Writes, into an output directory that becomes the ``ioc`` component of a signed bundle:

* Wazuh CDB lists ``edr-ioc-sha256``, ``edr-ioc-md5``, ``edr-ioc-ip``, ``edr-ioc-domain``
  (``key:source``). SHA-256 keys are written twice: lowercase hex (FIM ``syscheck.sha256_after``)
  and ``SHA256=<UPPER>`` (Sysmon ``hashes`` field with HashAlgorithms=SHA256).
* ``iocs.csv`` (Type,Value) for the Velociraptor ``Custom.EDR.IOCSweep`` artifact.
* ``iocs.yar`` is copied through when YARA rule files are given.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import re
import shutil
from pathlib import Path

from defusedxml import ElementTree as SafeET  # type: ignore[import-untyped]

from .errors import EdrError

TYPES = ("sha256", "md5", "ip", "domain")
_HEX = {"sha256": re.compile(r"^[0-9a-f]{64}$"), "md5": re.compile(r"^[0-9a-f]{32}$")}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_STIX = re.compile(
    r"\[\s*(file:hashes\.(?:'SHA-256'|\"SHA-256\"|SHA256|'MD5'|\"MD5\"|MD5)|ipv4-addr:value|ipv6-addr:value|"
    r"domain-name:value|url:value)\s*=\s*'([^']+)'\s*\]", re.I)
PLACEHOLDER = {"sha256": "0" * 64, "md5": "0" * 32, "ip": "0.0.0.0", "domain": "placeholder.invalid"}  # noqa: S104 - list key, not a bind


def normalise(kind: str, value: str) -> str | None:
    v = value.strip().strip('"').lower()
    if kind in _HEX:
        return v if _HEX[kind].match(v) else None
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return None
    if kind == "domain":
        v = v.rstrip(".")
        return v if _DOMAIN.match(v) else None
    return None


def _kind_from_stix(path: str) -> str:
    p = path.lower()
    if "sha-256" in p or "sha256" in p:
        return "sha256"
    if "md5" in p:
        return "md5"
    if "addr" in p:
        return "ip"
    return "domain"


def parse_stix(path: Path) -> list[tuple[str, str, str]]:
    data = json.loads(Path(path).read_text())
    objs = data.get("objects", [data]) if isinstance(data, dict) else data
    out = []
    for o in objs:
        if o.get("type") != "indicator" or o.get("pattern_type", "stix") != "stix":
            continue
        if o.get("revoked"):
            continue
        for m in _STIX.finditer(o.get("pattern", "")):
            kind, value = _kind_from_stix(m.group(1)), m.group(2)
            if m.group(1).lower().startswith("url:"):
                host = re.sub(r"^[a-z]+://", "", value, flags=re.I).split("/")[0].split(":")[0]
                kind, value = ("ip", host) if re.match(r"^[0-9.]+$", host) else ("domain", host)
            out.append((kind, value, o.get("name") or o.get("id", "stix")))
    return out


_OPENIOC_MAP = {
    "fileitem/sha256sum": "sha256", "fileitem/md5sum": "md5",
    "processitem/sha256sum": "sha256", "processitem/md5sum": "md5",
    "portitem/remoteip": "ip", "networkconnection/remoteip": "ip", "routeentryitem/destination": "ip",
    "dnsentryitem/host": "domain", "dnsentryitem/recordname": "domain", "network/dns": "domain",
    "urlhistoryitem/hostname": "domain",
}


def parse_openioc(path: Path) -> list[tuple[str, str, str]]:
    root = SafeET.parse(str(path)).getroot()
    name = "openioc"
    out = []
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag == "short_description" and el.text:
            name = el.text.strip()
        if tag != "IndicatorItem":
            continue
        ctx = next((c for c in el if c.tag.split("}")[-1] == "Context"), None)
        content = next((c for c in el if c.tag.split("}")[-1] == "Content"), None)
        if ctx is None or content is None or not content.text:
            continue
        kind = _OPENIOC_MAP.get(ctx.get("search", "").lower())
        if kind:
            out.append((kind, content.text, name))
    return out


def parse_csv(path: Path) -> list[tuple[str, str, str]]:
    out = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            t = (row.get("Type") or row.get("type") or "").strip().lower()
            t = {"sha-256": "sha256", "ipv4": "ip", "ipv4-addr": "ip", "ip-dst": "ip", "hostname": "domain",
                 "domain-name": "domain"}.get(t, t)
            if t in TYPES:
                out.append((t, row.get("Value") or row.get("value") or "", row.get("Source") or row.get("source") or Path(path).name))
    return out


def build(stix=(), openioc=(), csvs=(), yara=(), out_dir: Path = Path("ioc"), allowlist: set | None = None) -> dict:
    allowlist = {a.lower() for a in (allowlist or set())}
    raw = []
    for p in stix:
        raw += parse_stix(Path(p))
    for p in openioc:
        raw += parse_openioc(Path(p))
    for p in csvs:
        raw += parse_csv(Path(p))
    good: dict[str, dict[str, str]] = {t: {} for t in TYPES}
    rejected = 0
    for kind, value, src in raw:
        v = normalise(kind, value)
        if v is None or v in allowlist:
            rejected += 1
            continue
        good[kind].setdefault(v, re.sub(r"[^A-Za-z0-9_.-]+", "_", str(src))[:60] or "ioc")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for kind in TYPES:
        lines = []
        for v, src in sorted(good[kind].items()):
            lines.append(f"{v}:{src}")
            if kind == "sha256":
                lines.append(f"SHA256={v.upper()}:{src}")
        if not lines:  # Wazuh refuses to start on an empty CDB list
            lines = [f"{PLACEHOLDER[kind]}:placeholder"]
        (out_dir / f"edr-ioc-{kind}").write_text("\n".join(lines) + "\n")
    with open(out_dir / "iocs.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Type", "Value"])
        for kind in TYPES:
            for v in sorted(good[kind]):
                w.writerow([kind, v])
    yar = [Path(y) for y in yara]
    if yar:
        with open(out_dir / "iocs.yar", "w") as f:
            for y in yar:
                if not y.is_file():
                    raise EdrError(f"YARA file not found: {y}")
                f.write(f"// from {y.name}\n")
                f.write(y.read_text())
                f.write("\n")
    summary = {k: len(v) for k, v in good.items()} | {"rejected": rejected}
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def copy_lists_to_wazuh(ioc_dir: Path, lists_dir: Path) -> None:
    for kind in TYPES:
        shutil.copy2(Path(ioc_dir) / f"edr-ioc-{kind}", Path(lists_dir) / f"edr-ioc-{kind}")
