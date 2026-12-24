"""Deployment planning: one description of the estate -> checked, derived, rendered.

``deployment.yml`` describes what exists (Global, indexers, any number of SMS, the locations with their
WAN links and endpoint counts). The planner fills in everything that can be derived (each location's EDR
cap, telemetry level, event rate, parent and standby SMS), refuses plans that cannot work, and renders the
Ansible inventory, the per-location policy files and a sizing report from the same data, so the files
that must agree always do.

Example::

    name: purchaser-edr
    global: {address: 10.0.10.10}
    dr: {address: 10.0.20.10}                 # optional
    indexers: [10.0.10.11, 10.0.10.12, 10.0.10.13]
    sms:
      - {name: sms1, address: 10.1.0.10}
      - {name: sms2, address: 10.2.0.10}
    defaults: {cap_percent: 25, cap_min_kbps: 16, transfer_window: "22:00-06:00"}
    locations:
      - {name: loc001, relay: 10.101.1.5, lan: 10.101.1.0/24, link_kbps: 64, endpoints: 14, sms: sms1}
    locations_csv: locations.csv              # optional, same columns as the keys above
"""
from __future__ import annotations

import csv
import ipaddress
import json
import math
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from . import bandwidth, policy
from .errors import EdrError

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
_HHMM = r"([01]\d|2[0-3]):[0-5]\d"
WINDOW_RE = re.compile(rf"^(always|{_HHMM}-{_HHMM}(,{_HHMM}-{_HHMM})*)$")   # as edrctl sync --window
# 'auto' picks the richest of these that fits. 'full' (every Sysmon/Security event) is bursty and is
# only used where asked for, per location or as defaults.telemetry.
LEVEL_ORDER = ("standard", "minimal")

# Every number here is a default: the deployment file overrides it (defaults:, model:). Nothing limits
# how many SMS, indexer nodes, locations or endpoints a plan has.
DEFAULTS = {
    "cap_percent": 25,             # EDR share of each location link
    "cap_min_kbps": 16,            # never plan a location below this (unless the link itself is slower)
    "cap_max_kbps": 512,
    "max_utilisation": 0.6,        # planned daily average / cap; the rest is for bursts, hunts and response
    "telemetry": "auto",           # auto | minimal | standard | full
    "transfer_window": "22:00-06:00",
    "notify_seconds": 60,
    "endpoints_per_location": 10,  # assumed where a location gives no endpoint count
    "growth_percent": 25,          # every check leaves room for this much growth without re-planning
    "sms_capacity_endpoints": 1000,  # endpoints one SMS may carry incl. a failed neighbour's (per SMS: capacity_endpoints)
    "sync_bwlimit_percent": 75,    # share of the cap content sync may use inside its window
    "eps_min": 50,                 # bounds of the derived per-agent event rate (Wazuh agents send at least 50/s)
    "eps_max": 100,
    "outage_hours": 24,            # each agent buffers this long a WAN outage at the planned event volume
    "max_catchup_hours": 8,        # telemetry auto: after such an outage the backlog must be sent within this
}
WAZUH_MAX_QUEUE = 100000           # largest agent buffer Wazuh accepts (events)
WAZUH_MIN_EPS = 50                 # Wazuh raises a lower events_per_second to 50 ("throughput too low")
PEAK_FACTOR = 2                    # busy hours produce about twice the daily average
TOP_KEYS = {"name", "description", "global", "dr", "indexers", "sms", "defaults", "retention", "model",
            "branding", "locations", "locations_csv"}
LOC_KEYS = {"name", "relay", "lan", "link_kbps", "endpoints", "sms", "standby", "cap_kbps", "telemetry", "window", "eps"}
SMS_KEYS = {"name", "address", "host", "capacity_endpoints"}
RETENTION = {"alerts_days": 400, "telemetry_days": 180}

# Product branding shown to users: console, reports, login page, endpoint service names. The
# open-source components underneath keep their own names internally (see docs/branding.md).
BRANDING = {
    "product_name": "EDR",         # console title (max 36 characters), reports, installers, service display names
    "short_name": "edr",           # lower-case code: service and file names on endpoints, e.g. <short>-responder
    "organisation": "",            # optional, login page subtitle
    "logo": "",                    # wide logo (SVG or PNG, about 300 x 70): console menu, health check, login page
    "mark": "",                    # square mark (SVG or PNG): console header, loading screen, browser icon
    "report_logo": "",             # PNG or JPG for PDF reports (defaults to logo if that is a PNG)
    "report_header": "",           # PDF report header: at most 3 lines of 40 characters
    "report_footer": "",           # PDF report footer: at most 2 lines of 50 characters
}
SHORT_RE = re.compile(r"^[a-z][a-z0-9]{1,15}$")


def _branding(raw, base: Path, problems: list) -> dict:
    raw = dict(raw or {})
    unknown = set(raw) - set(BRANDING)
    if unknown:
        problems.append(f"branding: unknown keys {sorted(unknown)} (allowed: {sorted(BRANDING)})")
    b = {**BRANDING, **{k: ("" if v is None else str(v)) for k, v in raw.items() if k in BRANDING}}
    name = b["product_name"].strip()
    if not name or len(name) > 36 or any(c in name for c in "\"'<>\n"):
        problems.append("branding.product_name: 1-36 characters, no quotes, angle brackets or line breaks")
    if not SHORT_RE.match(b["short_name"]):
        problems.append("branding.short_name: 2-16 lower-case letters and digits, starting with a letter (e.g. kavach)")
    if len(b["organisation"]) > 60 or any(c in b["organisation"] for c in "\"'<>\n"):
        problems.append("branding.organisation: at most 60 characters, no quotes, angle brackets or line breaks")
    for key, exts in (("logo", (".svg", ".png")), ("mark", (".svg", ".png")), ("report_logo", (".png", ".jpg", ".jpeg"))):
        if not b[key]:
            continue
        f = (base / b[key]).resolve()
        if f.suffix.lower() not in exts:
            problems.append(f"branding.{key}: must be one of {list(exts)}")
        elif not f.is_file():
            problems.append(f"branding.{key}: file {f} not found")
        elif f.stat().st_size > 1_000_000:
            problems.append(f"branding.{key}: larger than 1 MB (the console's limit)")
        b[key] = str(f)
    if not b["report_logo"] and b["logo"].lower().endswith(".png"):
        b["report_logo"] = b["logo"]
    for key, rows, width in (("report_header", 3, 40), ("report_footer", 2, 50)):
        lines = b[key].splitlines()
        if len(lines) > rows or any(len(ln) > width for ln in lines):
            problems.append(f"branding.{key}: at most {rows} lines of {width} characters (console limit)")
    b["product_name"] = name
    b["agent_display_name"] = f"{name} agent"
    b["responder_service"] = f"{b['short_name']}-responder"
    b["responder_description"] = f"{name} response agent"
    return b


# Sizing figures (model: in the deployment file overrides them, e.g. with PoC measurements)
SIZING = {
    "alert_ratio": 0.03,                 # share of collected events that become indexed alerts
    "alert_doc_bytes": 1500,             # indexed alert incl. index overhead
    "archive_event_bytes": 400,          # raw event in SMS archives (compressed on disk)
    "sms_endpoints_per_vcpu": 60,
    "sms_endpoints_per_gb_ram": 30,
    "sms_min_vcpu": 4,
    "sms_min_ram_gb": 8,
    "indexer_events_per_day_per_vcpu": 1_000_000,
    "indexer_ram_gb_per_vcpu": 2,
    "indexer_min_vcpu": 8,
    "disk_margin": 1.3,                  # free-space margin on every data disk
}


class PlanError(EdrError):
    """The deployment description is invalid or cannot work. ``problems`` lists every issue found."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("deployment plan has problems:\n  - " + "\n  - ".join(problems))


@dataclass
class Location:
    name: str
    relay: str
    lan: str
    link_kbps: int
    endpoints: int
    sms: str = ""
    standby: str = ""
    cap_kbps: int = 0
    telemetry: str = ""
    window: str = ""
    eps: int = 0
    queue_size: int = 20000
    outage_hours: float = 0.0      # how long the agent buffer covers a WAN outage
    catchup_hours: float = 0.0     # time to send the backlog of a defaults.outage_hours outage
    sync_bwlimit_kbps: int = 0
    utilisation: float = 0.0
    daily_mb: float = 0.0
    planned_endpoints: int = 0     # endpoints incl. planned growth: what every check uses
    max_endpoints: int = 0         # what the cap carries at the chosen telemetry level
    derived: list = field(default_factory=list)   # which values the planner chose


@dataclass
class Plan:
    name: str
    global_address: str
    dr_address: str
    indexers: list
    sms: list            # [{name, address, host}]
    defaults: dict
    retention: dict
    locations: list      # [Location]
    warnings: list
    sms_load: dict       # name -> {primary, worst_case, failed_neighbour, locations, downlink_kbps, capacity, room}
    traffic: bandwidth.TrafficModel = field(default_factory=bandwidth.TrafficModel)
    branding: dict = field(default_factory=lambda: dict(BRANDING))
    sizing_model: dict = field(default_factory=lambda: dict(SIZING))

    def to_dict(self) -> dict:
        d = asdict(self)
        d["locations"] = [asdict(loc) for loc in self.locations]
        return d


# ------------------------------------------------------------------ loading

def _ip(value, what, problems):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        problems.append(f"{what}: {value!r} is not an IP address")
        return str(value)


def _int(value, what, problems, minimum=1):
    if isinstance(value, bool) or not isinstance(value, int):
        try:
            value = int(str(value).strip())
        except ValueError:
            problems.append(f"{what}: {value!r} is not a whole number")
            return 0
    if value < minimum:
        problems.append(f"{what}: must be at least {minimum}")
    return value


def _read_csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = []
        for row in csv.DictReader(f):
            clean = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            rows.append({k: v for k, v in clean.items() if v != ""})
        return rows


def load(path: Path) -> dict:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise PlanError([f"{path}: invalid YAML: {exc}"]) from exc
    if not isinstance(data, dict):
        raise PlanError([f"{path}: top level must be a mapping"])
    locs = list(data.get("locations") or [])
    if data.get("locations_csv"):
        csv_path = (path.parent / data["locations_csv"]).resolve()
        if not csv_path.exists():
            raise PlanError([f"locations_csv: {csv_path} not found"])
        locs += _read_csv(csv_path)
    data["locations"] = locs
    return data


# ------------------------------------------------------------------ planning

def _cap(link: int, d: dict) -> int:
    cap = round(link * d["cap_percent"] / 100)
    cap = max(cap, d["cap_min_kbps"])
    return int(min(cap, d["cap_max_kbps"], link))


def _budget(link, cap, endpoints, level, d, m):
    return bandwidth.budget(link, cap, endpoints, level, d["notify_seconds"], m, float(d["max_utilisation"]))


def _queue(level: str, link_kbps: int, d: dict, m) -> tuple[int, float]:
    """Agent buffer (events) for a WAN outage of d['outage_hours'], and the hours it actually covers."""
    per_hour = m.events_per_day[level] / 24 * PEAK_FACTOR
    base = 50000 if level == "minimal" or link_kbps <= 128 else 20000
    queue = int(min(WAZUH_MAX_QUEUE, max(base, -(-d["outage_hours"] * per_hour // 1000) * 1000)))
    return queue, round(queue / per_hour, 1)


def _catchup(endpoints: int, level: str, cap_kbps: int, utilisation: float, cover: float, d: dict, m) -> float:
    """Hours to send a location's backlog after an outage of d['outage_hours'], next to live traffic."""
    backlog_bits = (endpoints * m.events_per_day[level] / 24 * min(d["outage_hours"], cover)
                    * m.bytes_per_event * m.tunnel_overhead * 8)
    return round(backlog_bits / (cap_kbps * 1000 * max(0.05, 1 - utilisation)) / 3600, 1)


def _level(loc: Location, d: dict, m) -> tuple[str, float]:
    """Richest level that fits the cap and catches up after an outage in max_catchup_hours.

    If only the cap is met, the leanest level that fits is returned (the caller warns about catch-up)."""
    fallback = None
    for lvl in LEVEL_ORDER:
        b = _budget(loc.link_kbps, loc.cap_kbps, loc.planned_endpoints, lvl, d, m)
        if b.ok():
            cover = _queue(lvl, loc.link_kbps, d, m)[1]
            if _catchup(loc.planned_endpoints, lvl, loc.cap_kbps, b.utilisation, cover, d, m) <= d["max_catchup_hours"]:
                return lvl, b.utilisation
            fallback = (lvl, b.utilisation)
    if fallback:
        return fallback
    return "", _budget(loc.link_kbps, loc.cap_kbps, loc.planned_endpoints, "minimal", d, m).utilisation


def min_cap_kbps(endpoints: int, level: str, d: dict, m=None) -> int:
    """Smallest cap (kbit/s) that carries ``endpoints`` at ``level`` within the utilisation limit."""
    per_day = bandwidth.daily_bytes_per_endpoint(level, d["notify_seconds"], m) * endpoints
    return int(per_day * 8 / 86400 / 1000 / float(d["max_utilisation"])) + 1


def _eps(cap_kbps: int, endpoints: int, d: dict, m) -> int:
    """Each endpoint's fair share of the cap, in events per second (Wazuh client buffer drain rate).

    Wazuh agents never send slower than 50 events/s, which is more than a slow location's whole cap,
    so on slow links the relay's shaper limits the location and its fq_codel queue shares the cap
    fairly between the endpoints' connections (measured: docs/wan-measurements.md).
    """
    share = cap_kbps * 1000 / 8 / max(endpoints, 1) / m.bytes_per_event
    return int(max(d["eps_min"], min(d["eps_max"], share)))


def _grown(n: int, d: dict) -> int:
    return math.ceil(n * (1 + d["growth_percent"] / 100))


def sms_needed(total_planned: int, capacity: int, failover: bool = True) -> int:
    """SMS needed for ``total_planned`` endpoints when each can carry ``capacity`` including a failed
    neighbour's share (standby ring: one failure doubles one SMS's load)."""
    if not failover:
        return max(1, math.ceil(total_planned / capacity))
    return max(2, math.ceil(2 * total_planned / capacity))


def build(data: dict, base: Path | None = None) -> Plan:
    problems: list[str] = []
    warnings: list[str] = []
    unknown = set(data) - TOP_KEYS
    if unknown:
        problems.append(f"unknown top-level keys: {sorted(unknown)} (allowed: {sorted(TOP_KEYS)})")
    d = {**DEFAULTS, **(data.get("defaults") or {})}
    bad = set(data.get("defaults") or {}) - set(DEFAULTS)
    if bad:
        problems.append(f"defaults: unknown keys {sorted(bad)} (allowed: {sorted(DEFAULTS)})")
    if d["telemetry"] not in ("auto", *policy.LEVELS):
        problems.append(f"defaults.telemetry must be auto or one of {policy.LEVELS}")
    if not WINDOW_RE.match(str(d["transfer_window"])):
        problems.append("defaults.transfer_window must be HH:MM-HH:MM[,HH:MM-HH:MM...] or 'always'")
    if not 0 < float(d["max_utilisation"]) <= 1:
        problems.append("defaults.max_utilisation must be between 0 and 1")
    for k in ("cap_percent", "cap_min_kbps", "cap_max_kbps", "notify_seconds", "endpoints_per_location",
              "sms_capacity_endpoints", "sync_bwlimit_percent", "eps_min", "eps_max"):
        d[k] = _int(d[k], f"defaults.{k}", problems,
                    minimum=0 if k == "endpoints_per_location" else WAZUH_MIN_EPS if k.startswith("eps_") else 1)
    d["growth_percent"] = _int(d["growth_percent"], "defaults.growth_percent", problems, minimum=0)
    for k, fallback in (("outage_hours", 24.0), ("max_catchup_hours", 8.0)):
        try:
            d[k] = float(d[k])
            if d[k] <= 0:
                raise ValueError
        except (TypeError, ValueError):
            problems.append(f"defaults.{k} must be a positive number of hours")
            d[k] = fallback
    if d["eps_min"] > d["eps_max"]:
        problems.append("defaults.eps_min must not exceed eps_max")
    model = dict(data.get("model") or {})
    sizing_model = {**SIZING, **{k: model.pop(k) for k in list(model) if k in SIZING}}
    try:
        traffic = bandwidth.TrafficModel.from_dict(model)
        bad_levels = set(traffic.events_per_day) - set(policy.LEVELS)
        if bad_levels:
            problems.append(f"model.events_per_day: unknown levels {sorted(bad_levels)}")
    except (TypeError, ValueError) as exc:
        problems.append(f"model: {exc} (traffic keys: {sorted(bandwidth.TrafficModel.__dataclass_fields__)}; "
                        f"sizing keys: {sorted(SIZING)})")
        traffic = bandwidth.TrafficModel()
    branding = _branding(data.get("branding"), Path(base or "."), problems)
    retention = {**RETENTION, **(data.get("retention") or {})}
    for k in ("alerts_days", "telemetry_days"):
        retention[k] = _int(retention[k], f"retention.{k}", problems)

    name = str(data.get("name") or "edr")
    g = data.get("global") or {}
    if not g.get("address"):
        problems.append("global.address is required")
    global_address = _ip(g.get("address"), "global.address", problems) if g.get("address") else ""
    dr_address = _ip(data["dr"]["address"], "dr.address", problems) if (data.get("dr") or {}).get("address") else ""

    idx = []
    for i, entry in enumerate(data.get("indexers") or []):
        entry = entry if isinstance(entry, dict) else {"address": entry}
        idx.append({"name": entry.get("name") or f"edr-idx-{i + 1:02d}",
                    "address": _ip(entry.get("address"), f"indexers[{i}]", problems)})
    if len(idx) == 0:
        problems.append("indexers: at least one indexer node is required")
    elif len(idx) == 2:
        problems.append("indexers: use 1 node, or 3 or more - two nodes cannot keep a quorum (split brain)")

    sms = []
    for i, s in enumerate(data.get("sms") or []):
        if not isinstance(s, dict) or not s.get("name"):
            problems.append(f"sms[{i}]: needs name and address")
            continue
        if not NAME_RE.match(str(s["name"])):
            problems.append(f"sms[{i}]: name {s['name']!r} must be lower-case letters, digits and '-'")
        extra = set(s) - SMS_KEYS
        if extra:
            problems.append(f"sms {s['name']}: unknown keys {sorted(extra)} (allowed: {sorted(SMS_KEYS)})")
        cap = s.get("capacity_endpoints")
        sms.append({"name": str(s["name"]), "address": _ip(s.get("address"), f"sms {s['name']}", problems),
                    "host": str(s.get("host") or f"edr-{s['name']}"),
                    "capacity_endpoints": _int(cap, f"sms {s['name']}.capacity_endpoints", problems)
                    if cap else d["sms_capacity_endpoints"]})
    if not sms:
        problems.append("sms: at least one Site Management Server is required")
    sms_names = [s["name"] for s in sms]

    locations: list[Location] = []
    for i, raw in enumerate(data.get("locations") or []):
        where = f"location {raw.get('name', '#' + str(i + 1))}"
        extra = set(raw) - LOC_KEYS
        if extra:
            problems.append(f"{where}: unknown keys {sorted(extra)} (allowed: {sorted(LOC_KEYS)})")
        missing = [k for k in ("name", "relay", "lan", "link_kbps") if not raw.get(k) and raw.get(k) != 0]
        if missing:
            problems.append(f"{where}: missing {missing}")
            continue
        loc = Location(name=str(raw["name"]), relay=_ip(raw["relay"], f"{where}.relay", problems), lan=str(raw["lan"]),
                       link_kbps=_int(raw["link_kbps"], f"{where}.link_kbps", problems),
                       endpoints=_int(raw["endpoints"], f"{where}.endpoints", problems, minimum=0)
                       if raw.get("endpoints") not in (None, "") else -1,
                       sms=str(raw.get("sms") or ""), standby=str(raw.get("standby") or ""),
                       cap_kbps=_int(raw["cap_kbps"], f"{where}.cap_kbps", problems) if raw.get("cap_kbps") else 0,
                       telemetry=str(raw.get("telemetry") or ""), window=str(raw.get("window") or ""),
                       eps=_int(raw["eps"], f"{where}.eps", problems, minimum=WAZUH_MIN_EPS) if raw.get("eps") else 0)
        if not NAME_RE.match(loc.name):
            problems.append(f"{where}: name must be lower-case letters, digits and '-' (it becomes the Wazuh group)")
        try:
            net = ipaddress.ip_network(loc.lan, strict=False)
            loc.lan = str(net)
            if ipaddress.ip_address(loc.relay) not in net:
                warnings.append(f"{where}: relay {loc.relay} is outside its LAN {loc.lan} (fine if routed, check the firewall)")
        except ValueError:
            problems.append(f"{where}: lan {loc.lan!r} is not a network (e.g. 10.101.1.0/24)")
        if loc.sms and loc.sms not in sms_names:
            problems.append(f"{where}: sms {loc.sms!r} is not defined (have {sms_names})")
        if loc.standby and loc.standby not in sms_names:
            problems.append(f"{where}: standby {loc.standby!r} is not defined (have {sms_names})")
        if loc.standby and loc.standby == loc.sms:
            problems.append(f"{where}: standby must differ from sms")
        if loc.telemetry and loc.telemetry not in policy.LEVELS:
            problems.append(f"{where}: telemetry must be one of {policy.LEVELS}")
        if loc.window and not WINDOW_RE.match(loc.window):
            problems.append(f"{where}: window must be HH:MM-HH:MM[,HH:MM-HH:MM...] or 'always'")
        if loc.cap_kbps and loc.link_kbps and loc.cap_kbps > loc.link_kbps:
            problems.append(f"{where}: cap_kbps {loc.cap_kbps} exceeds link_kbps {loc.link_kbps}")
        locations.append(loc)

    _unique(problems, "SMS name", sms_names)
    _unique(problems, "location name", [loc.name for loc in locations])
    addresses = ([global_address] + ([dr_address] if dr_address else []) + [x["address"] for x in idx]
                 + [s["address"] for s in sms] + [loc.relay for loc in locations])
    _unique(problems, "address", addresses)
    nets = []
    for loc in locations:
        try:
            nets.append((loc.name, ipaddress.ip_network(loc.lan)))
        except ValueError:
            pass
    # sorted sweep: networks overlap only if one starts before the previous ones end (scales to any count)
    for version in (4, 6):
        ordered = sorted((n for n in nets if n[1].version == version), key=lambda x: (x[1].network_address, x[1].prefixlen))
        reach = None
        for name_, net in ordered:
            if reach and net.network_address <= reach[1].broadcast_address:
                problems.append(f"LANs of {reach[0]} ({reach[1]}) and {name_} ({net}) overlap")
            if not reach or net.broadcast_address > reach[1].broadcast_address:
                reach = (name_, net)
    if not locations:
        warnings.append("no locations yet: add them under locations: or in locations_csv")
    if problems:
        raise PlanError(problems)

    # -- endpoint counts: given, or the default per location; every check uses the count plus growth
    for loc in locations:
        if loc.endpoints < 0:
            loc.endpoints = d["endpoints_per_location"]
            loc.derived.append("endpoints")
        loc.planned_endpoints = _grown(loc.endpoints, d)

    # -- derive: SMS assignment (largest locations first onto the SMS with most free capacity), standby ring
    capacity = {s["name"]: s["capacity_endpoints"] for s in sms}
    load = {s: 0 for s in sms_names}
    for loc in locations:
        if loc.sms:
            load[loc.sms] += loc.planned_endpoints
    for loc in sorted((x for x in locations if not x.sms), key=lambda x: (-x.planned_endpoints, x.name)):
        loc.sms = min(sms_names, key=lambda s: (load[s] / capacity[s], sms_names.index(s)))
        load[loc.sms] += loc.planned_endpoints
        loc.derived.append("sms")
    for loc in locations:
        if not loc.standby and len(sms_names) > 1:
            loc.standby = sms_names[(sms_names.index(loc.sms) + 1) % len(sms_names)]
            loc.derived.append("standby")

    if len(sms_names) == 1:
        warnings.append("only one SMS: locations have no failover target")

    # -- derive: bandwidth
    for loc in locations:
        if not loc.cap_kbps:
            loc.cap_kbps = _cap(loc.link_kbps, d)
            loc.derived.append("cap_kbps")
        if not loc.window:
            loc.window = str(d["transfer_window"])
            loc.derived.append("window")
        n = loc.planned_endpoints
        growth = f" (incl. {d['growth_percent']} % growth)" if d["growth_percent"] else ""
        if loc.telemetry:
            loc.utilisation = _budget(loc.link_kbps, loc.cap_kbps, n, loc.telemetry, d, traffic).utilisation
            if loc.utilisation > d["max_utilisation"]:
                problems.append(
                    f"location {loc.name}: {n} endpoints{growth} at '{loc.telemetry}' need about "
                    f"{min_cap_kbps(n, loc.telemetry, d, traffic)} kbit/s, cap is {loc.cap_kbps} kbit/s")
        else:
            wanted = d["telemetry"]
            if wanted == "auto":
                lvl, util = _level(loc, d, traffic)
                if not lvl:
                    fits = _budget(loc.link_kbps, loc.cap_kbps, 1, "minimal", d, traffic).max_endpoints
                    problems.append(
                        f"location {loc.name}: {n} endpoints{growth} need at least "
                        f"{min_cap_kbps(n, 'minimal', d, traffic)} kbit/s even at 'minimal' telemetry; the cap of "
                        f"{loc.cap_kbps} kbit/s ({loc.link_kbps} kbit/s link) carries {fits} - raise cap_kbps or the link")
                    continue
                loc.telemetry, loc.utilisation = lvl, util
            else:
                loc.telemetry = wanted
                loc.utilisation = _budget(loc.link_kbps, loc.cap_kbps, n, wanted, d, traffic).utilisation
                if loc.utilisation > d["max_utilisation"]:
                    problems.append(f"location {loc.name}: '{wanted}' telemetry for {n} endpoints{growth} needs about "
                                    f"{min_cap_kbps(n, wanted, d, traffic)} kbit/s, cap is {loc.cap_kbps} kbit/s")
            loc.derived.append("telemetry")
        loc.max_endpoints = _budget(loc.link_kbps, loc.cap_kbps, 1, loc.telemetry, d, traffic).max_endpoints
        if not loc.eps:
            loc.eps = _eps(loc.cap_kbps, max(n, 1), d, traffic)
            loc.derived.append("eps")
        # Agent buffer: holds the events produced while the WAN is down, sent when it returns
        loc.queue_size, loc.outage_hours = _queue(loc.telemetry, loc.link_kbps, d, traffic)
        # after the link returns, the location's backlog shares the cap with live traffic
        loc.catchup_hours = _catchup(n, loc.telemetry, loc.cap_kbps, loc.utilisation, loc.outage_hours, d, traffic)
        if loc.catchup_hours > d["max_catchup_hours"]:
            warnings.append(f"location {loc.name}: after a {d['outage_hours']:g} h outage its backlog takes about "
                            f"{loc.catchup_hours:g} h to send at '{loc.telemetry}' telemetry (max_catchup_hours "
                            f"{d['max_catchup_hours']:g}); alerts from it arrive late meanwhile - raise the cap or lower telemetry")
        if loc.outage_hours < d["outage_hours"]:
            warnings.append(f"location {loc.name}: the agent buffer covers about {loc.outage_hours:g} h of WAN outage at "
                            f"'{loc.telemetry}' telemetry, less than outage_hours ({d['outage_hours']:g} h); events beyond "
                            f"that are lost during a longer outage (lower the telemetry level to cover more)")
        loc.sync_bwlimit_kbps = max(8, loc.cap_kbps * int(d["sync_bwlimit_percent"]) // 100)
        loc.daily_mb = round(bandwidth.daily_bytes_per_endpoint(loc.telemetry, d["notify_seconds"], traffic)
                             * loc.endpoints / 1e6, 2)
        loc.utilisation = round(loc.utilisation, 3)
        if loc.cap_kbps < 8:
            warnings.append(f"location {loc.name}: cap {loc.cap_kbps} kbit/s leaves almost no room for hunts and updates")

    # -- SMS load with one SMS failed (its locations move to their standby); counts include growth
    sms_load = {}
    overloaded = []
    for s in sms_names:
        mine = [loc for loc in locations if loc.sms == s]
        primary = sum(loc.planned_endpoints for loc in mine)
        worst, worst_from = primary, ""
        for failed in sms_names:
            if failed == s:
                continue
            extra = sum(loc.planned_endpoints for loc in locations if loc.sms == failed and loc.standby == s)
            if primary + extra > worst:
                worst, worst_from = primary + extra, failed
        served = [loc for loc in locations if s in (loc.sms, loc.standby)]
        cap = capacity[s]
        sms_load[s] = {"primary_endpoints": sum(loc.endpoints for loc in mine), "planned_endpoints": primary,
                       "worst_case_endpoints": worst, "worst_case_if_failed": worst_from,
                       "capacity_endpoints": cap, "room_endpoints": max(0, cap - worst),
                       "locations": len(mine), "standby_for": len(served) - len(mine),
                       "downlink_kbps": sum(loc.cap_kbps for loc in mine)}
        if worst > cap:
            overloaded.append(s)
            problems.append(f"SMS {s}: {worst} endpoints (incl. growth) if {worst_from or 'nothing'} fails exceeds its "
                            f"capacity of {cap} - move locations, raise capacity_endpoints, or add an SMS")
    if overloaded:
        total = sum(loc.planned_endpoints for loc in locations)
        avg_cap = sum(capacity.values()) // len(capacity)
        need = sms_needed(total, avg_cap, failover=len(sms_names) > 1)
        if need > len(sms_names):
            problems.append(f"the estate ({total} endpoints incl. growth) needs at least {need} SMS of capacity "
                            f"{avg_cap} with failover; the plan has {len(sms_names)}")
    if problems:
        raise PlanError(problems)
    return Plan(name, global_address, dr_address, idx, sms, d, retention, locations,
                [w for w in warnings if w], sms_load, traffic=traffic, sizing_model=sizing_model, branding=branding)


def _unique(problems, what, values):
    seen, dup = set(), set()
    for v in values:
        (dup if v in seen else seen).add(v)
    for v in sorted(dup):
        problems.append(f"duplicate {what}: {v}")


def from_file(path: Path) -> Plan:
    return build(load(path), Path(path).resolve().parent)


# ------------------------------------------------------------------ sizing

def _even_up(x: float, step: int = 2) -> int:
    return int(math.ceil(x / step) * step)


def sizing(p: Plan) -> dict:
    """Hardware per node, proportional to the plan (figures from SIZING, overridable under model:)."""
    z, ev = p.sizing_model, p.traffic.events_per_day
    total = sum(loc.endpoints for loc in p.locations)
    planned = sum(loc.planned_endpoints for loc in p.locations)
    events_day = sum(ev[loc.telemetry] * loc.planned_endpoints for loc in p.locations)
    alerts_gb = events_day * z["alert_ratio"] * z["alert_doc_bytes"] * p.retention["alerts_days"] / 1e9
    replicas = 2 if len(p.indexers) >= 3 else 1
    per_index_node_gb = alerts_gb * replicas / len(p.indexers) * z["disk_margin"]
    sms = {}
    for s in p.sms:
        n = p.sms_load[s["name"]]["worst_case_endpoints"]
        sms_ev = sum(ev[loc.telemetry] * loc.planned_endpoints for loc in p.locations if loc.sms == s["name"])
        archive_gb = sms_ev * z["archive_event_bytes"] * p.retention["telemetry_days"] / 1e9
        sms[s["name"]] = {
            "vcpu": max(z["sms_min_vcpu"], _even_up(n / z["sms_endpoints_per_vcpu"])),
            "ram_gb": max(z["sms_min_ram_gb"], _even_up(n / z["sms_endpoints_per_gb_ram"], 4)),
            "disk_gb": int(max(200, archive_gb * z["disk_margin"] + 100)),
            "endpoints_worst_case": n,
        }
    idx_vcpu = max(z["indexer_min_vcpu"], _even_up(events_day / max(len(p.indexers), 1) / z["indexer_events_per_day_per_vcpu"]))
    return {
        "endpoints": total, "planned_endpoints": planned, "locations": len(p.locations), "sms": len(p.sms),
        "events_per_day": int(events_day), "alerts_storage_gb": round(alerts_gb, 1),
        "indexer_node": {"count": len(p.indexers), "vcpu": idx_vcpu, "ram_gb": idx_vcpu * z["indexer_ram_gb_per_vcpu"],
                         "disk_gb": int(max(200, per_index_node_gb + 50)), "replicas": replicas},
        "sms_nodes": sms,
        "relay": {"vcpu": 2, "ram_gb": 2, "disk_gb": 50},
    }


# ------------------------------------------------------------------ rendering

GENERATED = "Generated by 'edrctl plan render' from {src}. Do not edit: change the deployment file and render again."


def _header(src: str) -> str:
    return "# " + GENERATED.format(src=src) + "\n"


def inventory(p: Plan) -> dict:
    sms_host = {s["name"]: s["host"] for s in p.sms}
    relays = {}
    for loc in p.locations:
        relays[f"relay-{loc.name}"] = {
            "ansible_host": loc.relay, "location": loc.name, "agent_group": loc.name,
            "parent_sms": sms_host[loc.sms], **({"standby_sms": sms_host[loc.standby]} if loc.standby else {}),
            "link_kbps": loc.link_kbps, "endpoints": loc.endpoints, "edr_cap_kbps": loc.cap_kbps,
            "edr_bulk_window": loc.window, "edr_sync_bwlimit_kbps": loc.sync_bwlimit_kbps,
            "relay_allowed_networks": [loc.lan], "telemetry_level": loc.telemetry,
        }
    children = {
        "indexer": {"hosts": {i["name"]: {"ansible_host": i["address"], "indexer_node_name": i["name"]} for i in p.indexers}},
        "global": {"hosts": {"edr-global-01": {"ansible_host": p.global_address, "wazuh_node_name": "master"}}},
        "dr": {"hosts": {"edr-dr-01": {"ansible_host": p.dr_address}} if p.dr_address else {}},
        "sms": {"hosts": {s["host"]: {"ansible_host": s["address"], "region": s["name"], "wazuh_node_name": s["name"]}
                          for s in p.sms}},
        "relays": {"hosts": relays},
    }
    return {"all": {"children": children}}


BRANDING_PUBLIC = ("product_name", "short_name", "organisation", "agent_display_name", "responder_service",
                   "responder_description")


def branding_public(p: Plan) -> dict:
    """The branding endpoints and installers need (no file paths): configs/branding.json."""
    return {k: p.branding[k] for k in BRANDING_PUBLIC}


def group_vars(p: Plan, inventory_dir: Path | None = None) -> dict:
    brand = {k: v for k, v in p.branding.items()}
    for k in ("logo", "mark", "report_logo"):
        if brand[k] and inventory_dir:
            brand[k] = os.path.relpath(brand[k], Path(inventory_dir).resolve())   # roles: {{ inventory_dir }}/<path>
    return {
        "edr_brand": brand,
        "edr_deployment_name": p.name,
        "alert_retention_days": p.retention["alerts_days"],
        "telemetry_retention_days": p.retention["telemetry_days"],
        "edr_bulk_window": p.defaults["transfer_window"],
        "edr_cap_kbps": p.defaults["cap_min_kbps"],
    }


def group_policy(loc: Location) -> dict:
    return {
        "region": loc.sms,
        "description": f"{loc.name}: {loc.endpoints} endpoints, {loc.link_kbps} kbit/s link, EDR cap {loc.cap_kbps} kbit/s",
        "settings": {
            "telemetry.level": loc.telemetry,
            "agent.eps": loc.eps,
            "agent.queue_size": loc.queue_size,
            "bandwidth.cap_kbps": loc.cap_kbps,
            "bandwidth.bulk_window": loc.window,
            "labels": {"site": loc.name},
        },
    }


def _dump(data) -> str:
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False, width=120)


def render(p: Plan, src: str, inventory_dir: Path | None = None, policy_dir: Path | None = None,
           report: Path | None = None, configs_dir: Path | None = None) -> list[Path]:
    """Write the inventory, group variables, location policies, report and endpoint branding file."""
    written = []
    if configs_dir:
        f = Path(configs_dir) / "branding.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(branding_public(p), indent=1) + "\n")   # one key per line: installers read it with sed
        written.append(f)
    if inventory_dir:
        inv = Path(inventory_dir)
        (inv / "group_vars" / "all").mkdir(parents=True, exist_ok=True)
        f = inv / "hosts.yml"
        f.write_text(_header(src) + "# Hand-managed hosts (e.g. Linux endpoints) go in endpoints.yml next to this file.\n"
                     + _dump(inventory(p)))
        written.append(f)
        f = inv / "group_vars" / "all" / "plan.yml"
        f.write_text(_header(src) + _dump(group_vars(p, inv)))
        written.append(f)
        ep = inv / "endpoints.yml"
        if not ep.exists():
            ep.write_text("# Hand-managed inventory: Linux endpoints deployed with playbooks/agents-linux.yml.\n"
                          "# Each host needs agent_relay (its location relay IP); agent_group is optional (the relay reports it).\n"
                          "all:\n  children:\n    linux_endpoints:\n      hosts: {}\n")
            written.append(ep)
    if policy_dir:
        pol = Path(policy_dir)
        (pol / "groups").mkdir(parents=True, exist_ok=True)
        (pol / "regions").mkdir(parents=True, exist_ok=True)
        keep = set()
        for loc in p.locations:
            f = pol / "groups" / f"{loc.name}.yml"
            f.write_text(_header(src) + _dump(group_policy(loc)))
            keep.add(f.name)
            written.append(f)
        for old in (pol / "groups").glob("*.yml"):   # locations removed from the plan
            if old.name not in keep and old.read_text().startswith("# Generated by 'edrctl plan render'"):
                old.unlink()
        for s in p.sms:
            f = pol / "regions" / f"{s['name']}.yml"
            if not f.exists():
                f.write_text(f"description: Region {s['name']} - settings shared by its locations (hand-edited)\n"
                             "settings: {}\nlocked: []\n")
                written.append(f)
        if (pol / "global.yml").exists():
            policy.resolve(pol)      # the rendered groups must be valid against global/region locks
    if report:
        Path(report).write_text(report_markdown(p, src))
        written.append(Path(report))
    return written


def _cover(hours: float) -> str:
    return f"{hours / 24:.0f} days" if hours >= 72 else f"{hours:.0f} h"


def report_markdown(p: Plan, src: str) -> str:
    sz = sizing(p)
    lines = [
        f"# Deployment plan: {p.name} ({p.branding['product_name']})",
        "",
        f"<!-- {GENERATED.format(src=src)} -->",
        "",
        f"**{sz['endpoints']} endpoints** ({sz['planned_endpoints']} planned with {p.defaults['growth_percent']} % growth) "
        f"in **{sz['locations']} locations**, **{sz['sms']} SMS**, **{len(p.indexers)} indexer node(s)**, "
        f"DR {'yes' if p.dr_address else 'no'}. Alerts kept {p.retention['alerts_days']} days, raw telemetry "
        f"{p.retention['telemetry_days']} days.",
        "",
        "Values marked * were derived by the planner (not set in the deployment file); endpoint counts marked * are",
        "the assumed default. All checks include the planned growth. Traffic and sizing figures are the model in",
        "the deployment file (`model:`), or the defaults in `edrctl/src/edrctl/bandwidth.py` and `plan.py`.",
        "",
        "## Site Management Servers",
        "",
        "| SMS | Address | Locations | Standby for | Endpoints | Planned, if a neighbour fails | Capacity | Room | "
        "Downlink caps (kbit/s) | vCPU | RAM GB | Disk GB |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for s in p.sms:
        ld, hw = p.sms_load[s["name"]], sz["sms_nodes"][s["name"]]
        worst = f"{ld['worst_case_endpoints']}" + (f" ({ld['worst_case_if_failed']} down)" if ld["worst_case_if_failed"] else "")
        lines.append(f"| {s['name']} | {s['address']} | {ld['locations']} | {ld['standby_for']} | {ld['primary_endpoints']} | "
                     f"{worst} | {ld['capacity_endpoints']} | {ld['room_endpoints']} | {ld['downlink_kbps']} | "
                     f"{hw['vcpu']} | {hw['ram_gb']} | {hw['disk_gb']} |")
    ix = sz["indexer_node"]
    lines += [
        "",
        "## Central tier",
        "",
        "| Node | Count | vCPU | RAM GB | Disk GB each |",
        "|---|---|---|---|---|",
        f"| Indexer | {ix['count']} | {ix['vcpu']} | {ix['ram_gb']} | {ix['disk_gb']} |",
        "| Global (master, dashboard, repository) | 1 | 8 | 16 | 300 |",
        *(["| DR | 1 | 8 | 32 | " + str(ix["disk_gb"] * ix["count"]) + " |"] if p.dr_address else []),
        f"| Relay (per location) | {len(p.locations)} | 2 | 2 | 50 |",
        "",
        f"Estimated {sz['events_per_day']:,} events per day; indexed alerts about {sz['alerts_storage_gb']} GB over the "
        f"retention period ({ix['replicas']} cop{'ies' if ix['replicas'] > 1 else 'y'} kept).",
        "",
        "## Locations",
        "",
        f"*Outage cover*: how long each agent's buffer holds the events of a WAN outage (target "
        f"{p.defaults['outage_hours']:g} h, `outage_hours`), at twice the average event rate. *Catch-up*: how long the",
        "location's backlog of such an outage takes to send when the link returns, sharing the cap with live",
        "traffic; new alerts from that location queue behind it meanwhile. Measured: [wan-measurements.md](wan-measurements.md).",
        "",
        "| Location | SMS | Standby | Endpoints | Cap carries up to | Link | EDR cap | Telemetry | Events/s per endpoint "
        "| Planned use of cap | Window | Outage cover | Catch-up |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]

    def mark(loc, key, value):
        return f"{value}*" if key in loc.derived else f"{value}"
    for loc in sorted(p.locations, key=lambda x: (x.sms, x.name)):
        lines.append(f"| {loc.name} | {mark(loc, 'sms', loc.sms)} | {mark(loc, 'standby', loc.standby or '-')} | "
                     f"{mark(loc, 'endpoints', loc.endpoints)} | {loc.max_endpoints} | "
                     f"{loc.link_kbps} | {mark(loc, 'cap_kbps', loc.cap_kbps)} | {mark(loc, 'telemetry', loc.telemetry)} | "
                     f"{mark(loc, 'eps', loc.eps)} | {loc.utilisation:.0%} | {mark(loc, 'window', loc.window)} | "
                     f"{_cover(loc.outage_hours)} | {loc.catchup_hours:g} h |")
    if p.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in p.warnings]
    return "\n".join(lines) + "\n"
