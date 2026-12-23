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

DEFAULTS = {
    "cap_percent": 25,             # EDR share of each location link
    "cap_min_kbps": 16,            # never plan a location below this (unless the link itself is slower)
    "cap_max_kbps": 512,
    "max_utilisation": 0.6,        # planned daily average / cap; the rest is for bursts, hunts and response
    "telemetry": "auto",           # auto | minimal | standard | full
    "transfer_window": "22:00-06:00",
    "notify_seconds": 60,
    "sms_capacity_endpoints": 1000,  # endpoints one SMS may carry, including a failed neighbour's
    "sync_bwlimit_percent": 75,    # share of the cap content sync may use inside its window
}
TOP_KEYS = {"name", "description", "global", "dr", "indexers", "sms", "defaults", "retention", "locations", "locations_csv"}
LOC_KEYS = {"name", "relay", "lan", "link_kbps", "endpoints", "sms", "standby", "cap_kbps", "telemetry", "window", "eps"}
RETENTION = {"alerts_days": 400, "telemetry_days": 180}

# Planning figures for the sizing report (replace with PoC measurements).
ALERT_RATIO = 0.03             # share of collected events that become indexed alerts
ALERT_DOC_BYTES = 1500         # indexed alert incl. index overhead
ARCHIVE_EVENT_BYTES = 400      # raw event in SMS archives (compressed on disk)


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
    sync_bwlimit_kbps: int = 0
    utilisation: float = 0.0
    daily_mb: float = 0.0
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
    sms_load: dict       # name -> {primary, worst_case, failed_neighbour, locations, downlink_kbps}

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


def _level(loc: Location, d: dict) -> tuple[str, float]:
    for lvl in LEVEL_ORDER:
        b = bandwidth.budget(loc.link_kbps, loc.cap_kbps, loc.endpoints, lvl, d["notify_seconds"])
        if b.utilisation <= d["max_utilisation"]:
            return lvl, b.utilisation
    b = bandwidth.budget(loc.link_kbps, loc.cap_kbps, loc.endpoints, "minimal", d["notify_seconds"])
    return "", b.utilisation


def min_cap_kbps(endpoints: int, level: str, d: dict) -> int:
    """Smallest cap (kbit/s) that carries ``endpoints`` at ``level`` within the utilisation limit."""
    per_day = bandwidth.daily_bytes_per_endpoint(level, d["notify_seconds"]) * endpoints
    return int(per_day * 8 / 86400 / 1000 / d["max_utilisation"]) + 1


def _eps(cap_kbps: int, endpoints: int) -> int:
    """Each endpoint's fair share of the cap, in events per second (Wazuh client buffer drain rate).

    Bursts above the share wait in the agent's local buffer instead of the WAN queue, which keeps
    alerts and keep-alives moving on slow links (see docs/bandwidth.md, restart bursts).
    """
    share = cap_kbps * 1000 / 8 / max(endpoints, 1) / bandwidth.BYTES_PER_EVENT
    return int(max(2, min(100, share)))


def build(data: dict) -> Plan:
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
        sms.append({"name": str(s["name"]), "address": _ip(s.get("address"), f"sms {s['name']}", problems),
                    "host": str(s.get("host") or f"edr-{s['name']}")})
    if not sms:
        problems.append("sms: at least one Site Management Server is required")
    sms_names = [s["name"] for s in sms]

    locations: list[Location] = []
    for i, raw in enumerate(data.get("locations") or []):
        where = f"location {raw.get('name', '#' + str(i + 1))}"
        extra = set(raw) - LOC_KEYS
        if extra:
            problems.append(f"{where}: unknown keys {sorted(extra)} (allowed: {sorted(LOC_KEYS)})")
        missing = [k for k in ("name", "relay", "lan", "link_kbps", "endpoints") if not raw.get(k) and raw.get(k) != 0]
        if missing:
            problems.append(f"{where}: missing {missing}")
            continue
        loc = Location(name=str(raw["name"]), relay=_ip(raw["relay"], f"{where}.relay", problems), lan=str(raw["lan"]),
                       link_kbps=_int(raw["link_kbps"], f"{where}.link_kbps", problems),
                       endpoints=_int(raw["endpoints"], f"{where}.endpoints", problems, minimum=0),
                       sms=str(raw.get("sms") or ""), standby=str(raw.get("standby") or ""),
                       cap_kbps=_int(raw["cap_kbps"], f"{where}.cap_kbps", problems) if raw.get("cap_kbps") else 0,
                       telemetry=str(raw.get("telemetry") or ""), window=str(raw.get("window") or ""),
                       eps=_int(raw["eps"], f"{where}.eps", problems) if raw.get("eps") else 0)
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
    for a in range(len(nets)):
        for b in range(a + 1, len(nets)):
            if nets[a][1].overlaps(nets[b][1]):
                problems.append(f"LANs of {nets[a][0]} ({nets[a][1]}) and {nets[b][0]} ({nets[b][1]}) overlap")
    if problems:
        raise PlanError(problems)

    # -- derive: SMS assignment (largest locations first onto the least loaded SMS), standby ring
    load = {s: 0 for s in sms_names}
    for loc in locations:
        if loc.sms:
            load[loc.sms] += loc.endpoints
    for loc in sorted((x for x in locations if not x.sms), key=lambda x: (-x.endpoints, x.name)):
        loc.sms = min(sms_names, key=lambda s: (load[s], sms_names.index(s)))
        load[loc.sms] += loc.endpoints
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
        if loc.endpoints == 0:
            loc.telemetry = loc.telemetry or "standard"
            warnings.append(f"location {loc.name}: no endpoints yet")
        elif loc.telemetry:
            b = bandwidth.budget(loc.link_kbps, loc.cap_kbps, loc.endpoints, loc.telemetry, d["notify_seconds"])
            loc.utilisation = b.utilisation
            if b.utilisation > d["max_utilisation"]:
                problems.append(
                    f"location {loc.name}: {loc.endpoints} endpoints at '{loc.telemetry}' need about "
                    f"{min_cap_kbps(loc.endpoints, loc.telemetry, d)} kbit/s, cap is {loc.cap_kbps} kbit/s")
        else:
            wanted = d["telemetry"]
            if wanted == "auto":
                lvl, util = _level(loc, d)
                if not lvl:
                    problems.append(
                        f"location {loc.name}: {loc.endpoints} endpoints need at least "
                        f"{min_cap_kbps(loc.endpoints, 'minimal', d)} kbit/s even at 'minimal' telemetry; the cap is "
                        f"{loc.cap_kbps} kbit/s of a {loc.link_kbps} kbit/s link - raise cap_kbps or the link")
                    continue
                loc.telemetry, loc.utilisation = lvl, util
            else:
                loc.telemetry = wanted
                b = bandwidth.budget(loc.link_kbps, loc.cap_kbps, loc.endpoints, wanted, d["notify_seconds"])
                loc.utilisation = b.utilisation
                if b.utilisation > d["max_utilisation"]:
                    problems.append(f"location {loc.name}: '{wanted}' telemetry needs about "
                                    f"{min_cap_kbps(loc.endpoints, wanted, d)} kbit/s, cap is {loc.cap_kbps} kbit/s")
            loc.derived.append("telemetry")
        if not loc.eps:
            loc.eps = _eps(loc.cap_kbps, loc.endpoints)
            loc.derived.append("eps")
        loc.queue_size = 50000 if loc.telemetry == "minimal" or loc.link_kbps <= 128 else 20000
        loc.sync_bwlimit_kbps = max(8, loc.cap_kbps * int(d["sync_bwlimit_percent"]) // 100)
        loc.daily_mb = round(bandwidth.daily_bytes_per_endpoint(loc.telemetry, d["notify_seconds"]) * loc.endpoints / 1e6, 2)
        loc.utilisation = round(loc.utilisation, 3)
        if loc.cap_kbps < 8:
            warnings.append(f"location {loc.name}: cap {loc.cap_kbps} kbit/s leaves almost no room for hunts and updates")

    # -- SMS load with one SMS failed (its locations move to their standby)
    sms_load = {}
    for s in sms_names:
        mine = [loc for loc in locations if loc.sms == s]
        primary = sum(loc.endpoints for loc in mine)
        worst, worst_from = primary, ""
        for failed in sms_names:
            if failed == s:
                continue
            extra = sum(loc.endpoints for loc in locations if loc.sms == failed and loc.standby == s)
            if primary + extra > worst:
                worst, worst_from = primary + extra, failed
        served = [loc for loc in locations if s in (loc.sms, loc.standby)]
        sms_load[s] = {"primary_endpoints": primary, "worst_case_endpoints": worst, "worst_case_if_failed": worst_from,
                       "locations": len(mine), "standby_for": len(served) - len(mine),
                       "downlink_kbps": sum(loc.cap_kbps for loc in mine)}
        if worst > d["sms_capacity_endpoints"]:
            problems.append(f"SMS {s}: {worst} endpoints if {worst_from or 'nothing'} fails exceeds "
                            f"sms_capacity_endpoints {d['sms_capacity_endpoints']} - add an SMS or move locations")
    if problems:
        raise PlanError(problems)
    return Plan(name, global_address, dr_address, idx, sms, d, retention, locations,
                [w for w in warnings if w], sms_load)


def _unique(problems, what, values):
    seen, dup = set(), set()
    for v in values:
        (dup if v in seen else seen).add(v)
    for v in sorted(dup):
        problems.append(f"duplicate {what}: {v}")


def from_file(path: Path) -> Plan:
    return build(load(path))


# ------------------------------------------------------------------ sizing

def sizing(p: Plan) -> dict:
    total = sum(loc.endpoints for loc in p.locations)
    events_day = sum(policy_events(loc.telemetry) * loc.endpoints for loc in p.locations)
    alerts_gb = events_day * ALERT_RATIO * ALERT_DOC_BYTES * p.retention["alerts_days"] / 1e9
    replicas = 2 if len(p.indexers) >= 3 else 1
    per_index_node_gb = alerts_gb * replicas / len(p.indexers) * 1.3   # 30 % free-space margin
    sms = {}
    for s in p.sms:
        n = p.sms_load[s["name"]]["worst_case_endpoints"]
        ev = sum(policy_events(loc.telemetry) * loc.endpoints for loc in p.locations if loc.sms == s["name"])
        archive_gb = ev * ARCHIVE_EVENT_BYTES * p.retention["telemetry_days"] / 1e9
        vcpu, ram = (4, 8) if n <= 250 else (8, 16) if n <= 600 else (12, 32) if n <= 1200 else (16, 64)
        sms[s["name"]] = {"vcpu": vcpu, "ram_gb": ram, "disk_gb": int(max(200, archive_gb * 1.3 + 100)),
                          "endpoints_worst_case": n}
    idx_vcpu, idx_ram = (8, 16) if total <= 1500 else (8, 32) if total <= 5000 else (16, 64)
    return {
        "endpoints": total, "locations": len(p.locations), "sms": len(p.sms),
        "events_per_day": int(events_day), "alerts_storage_gb": round(alerts_gb, 1),
        "indexer_node": {"count": len(p.indexers), "vcpu": idx_vcpu, "ram_gb": idx_ram,
                         "disk_gb": int(max(200, per_index_node_gb + 50)), "replicas": replicas},
        "sms_nodes": sms,
        "relay": {"vcpu": 2, "ram_gb": 2, "disk_gb": 50},
    }


def policy_events(level: str) -> int:
    return bandwidth.EVENTS_PER_DAY[level]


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


def group_vars(p: Plan) -> dict:
    return {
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
           report: Path | None = None) -> list[Path]:
    """Write the inventory, group variables, location policies and report. Returns the files written."""
    written = []
    if inventory_dir:
        inv = Path(inventory_dir)
        (inv / "group_vars" / "all").mkdir(parents=True, exist_ok=True)
        f = inv / "hosts.yml"
        f.write_text(_header(src) + "# Hand-managed hosts (e.g. Linux endpoints) go in endpoints.yml next to this file.\n"
                     + _dump(inventory(p)))
        written.append(f)
        f = inv / "group_vars" / "all" / "plan.yml"
        f.write_text(_header(src) + _dump(group_vars(p)))
        written.append(f)
        ep = inv / "endpoints.yml"
        if not ep.exists():
            ep.write_text("# Hand-managed inventory: Linux endpoints deployed with playbooks/agents-linux.yml.\n"
                          "# Each host needs agent_relay (its location relay IP) and agent_group (the location name).\n"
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


def report_markdown(p: Plan, src: str) -> str:
    sz = sizing(p)
    lines = [
        f"# Deployment plan: {p.name}",
        "",
        f"<!-- {GENERATED.format(src=src)} -->",
        "",
        f"**{sz['endpoints']} endpoints** in **{sz['locations']} locations**, **{sz['sms']} SMS**, "
        f"**{len(p.indexers)} indexer node(s)**, DR {'yes' if p.dr_address else 'no'}. "
        f"Alerts kept {p.retention['alerts_days']} days, raw telemetry {p.retention['telemetry_days']} days.",
        "",
        "Values marked * were derived by the planner (not set in the deployment file). Traffic figures are",
        "planning estimates (`edrctl/src/edrctl/bandwidth.py`); replace them with PoC measurements.",
        "",
        "## Site Management Servers",
        "",
        "| SMS | Address | Locations (primary) | Standby for | Endpoints | Endpoints if a neighbour fails "
        "| Downlink caps (kbit/s) | vCPU | RAM GB | Disk GB |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for s in p.sms:
        ld, hw = p.sms_load[s["name"]], sz["sms_nodes"][s["name"]]
        worst = f"{ld['worst_case_endpoints']}" + (f" ({ld['worst_case_if_failed']} down)" if ld["worst_case_if_failed"] else "")
        lines.append(f"| {s['name']} | {s['address']} | {ld['locations']} | {ld['standby_for']} | {ld['primary_endpoints']} | "
                     f"{worst} | {ld['downlink_kbps']} | {hw['vcpu']} | {hw['ram_gb']} | {hw['disk_gb']} |")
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
        "| Location | SMS | Standby | Endpoints | Link | EDR cap | Telemetry | Events/s per endpoint | Planned use of cap | Window |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]

    def mark(loc, key, value):
        return f"{value}*" if key in loc.derived else f"{value}"
    for loc in sorted(p.locations, key=lambda x: (x.sms, x.name)):
        lines.append(f"| {loc.name} | {mark(loc, 'sms', loc.sms)} | {mark(loc, 'standby', loc.standby or '-')} | {loc.endpoints} | "
                     f"{loc.link_kbps} | {mark(loc, 'cap_kbps', loc.cap_kbps)} | {mark(loc, 'telemetry', loc.telemetry)} | "
                     f"{mark(loc, 'eps', loc.eps)} | {loc.utilisation:.0%} | {mark(loc, 'window', loc.window)} |")
    if p.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in p.warnings]
    return "\n".join(lines) + "\n"
