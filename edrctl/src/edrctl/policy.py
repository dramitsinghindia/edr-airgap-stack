"""Hierarchical policy: global -> region (SMS) -> group (spec 2.7, 2.19, 2.21, 8.5).

Policies are YAML files in a directory::

    policies/global.yml
    policies/regions/<region>.yml
    policies/groups/<group>.yml      # 'region: <region>' names its parent

Each file has ``settings`` (dotted keys) and optional ``locked`` (keys children may not
override). The merged result is rendered as a Wazuh centralized ``agent.conf`` per group
(one Wazuh group per policy group) and an ``effective.json`` for audit and the shaper.
"""
from __future__ import annotations

import json
from pathlib import Path
from xml.sax.saxutils import escape

import yaml

from .errors import PolicyError

LEVELS = ("minimal", "standard", "full")
# After an agent restart, inventory and FIM state are re-synchronised. Unbounded, that burst fills a
# 16 kbit/s share for minutes and delays alerts behind it, so it is rate-limited by level.
SYNC_EPS = {"minimal": 1, "standard": 5, "full": 10}

SCHEMA: dict[str, tuple[type, object]] = {
    # key: (type, default)
    "telemetry.level": (str, "standard"),
    "agent.eps": (int, 100),
    "agent.queue_size": (int, 20000),
    # state synchronisation (inventory, FIM database) messages per second; 0 = by telemetry level
    "sync.max_eps": (int, 0),
    "fim.frequency_seconds": (int, 43200),
    "fim.realtime": (list, []),
    "fim.scheduled": (list, []),
    "inventory.interval": (str, "12h"),
    "sca.interval": (str, "24h"),
    "rootcheck.frequency_seconds": (int, 43200),
    "bandwidth.cap_kbps": (int, 16),
    "bandwidth.bulk_window": (str, "22:00-06:00"),
    "bandwidth.bulk_kbps": (int, 32),
    "container.monitoring": (bool, False),
    # ransomware decoy files (placed by the installers) watched in real time; any change isolates
    "decoys.enabled": (bool, True),
    "labels": (dict, {}),
}

WIN_SECURITY = {
    "minimal": "Event/System[EventID=1102 or EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672 or "
               "EventID=4697 or EventID=4698 or EventID=4702 or EventID=4719 or EventID=4720 or EventID=4726 or "
               "EventID=4732 or EventID=4740]",
    "standard": "Event/System[EventID != 5145 and EventID != 5156 and EventID != 5158 and EventID != 4662 and "
                "EventID != 4658 and EventID != 4690]",
    "full": "",
}
WIN_SYSMON = {
    "minimal": "Event/System[EventID=1 or EventID=8 or EventID=10 or EventID=12 or EventID=13 or EventID=25]",
    "standard": "Event/System[EventID=1 or EventID=3 or EventID=7 or EventID=8 or EventID=10 or EventID=11 or "
                "EventID=12 or EventID=13 or EventID=22 or EventID=23 or EventID=25]",
    "full": "",
}


def _load(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path}: invalid YAML: {exc}") from exc
    unknown = set(data) - {"name", "description", "region", "settings", "locked"}
    if unknown:
        raise PolicyError(f"{path}: unknown top-level keys {sorted(unknown)}")
    for key, value in (data.get("settings") or {}).items():
        _check(path, key, value)
    for key in data.get("locked") or []:
        if key not in SCHEMA:
            raise PolicyError(f"{path}: cannot lock unknown setting {key!r}")
    return data


def _check(path, key, value):
    if key not in SCHEMA:
        raise PolicyError(f"{path}: unknown setting {key!r}")
    typ = SCHEMA[key][0]
    if typ is int and (isinstance(value, bool) or not isinstance(value, int)):
        raise PolicyError(f"{path}: {key} must be an integer")
    if typ is not int and not isinstance(value, typ):
        raise PolicyError(f"{path}: {key} must be {typ.__name__}")
    if key == "telemetry.level" and value not in LEVELS:
        raise PolicyError(f"{path}: telemetry.level must be one of {LEVELS}")
    if key == "agent.eps" and not 50 <= value <= 1000:
        raise PolicyError(f"{path}: agent.eps must be 50..1000 (Wazuh agents send at least 50 events/s)")
    if key in ("bandwidth.cap_kbps", "bandwidth.bulk_kbps") and value < 1:
        raise PolicyError(f"{path}: {key} must be >= 1")


def resolve(policy_dir: Path) -> dict[str, dict]:
    """Return {group: {"region": r, "settings": {...}, "sources": {key: layer}}}."""
    policy_dir = Path(policy_dir)
    g = _load(policy_dir / "global.yml")
    regions = {p.stem: _load(p) for p in sorted((policy_dir / "regions").glob("*.yml"))}
    out = {}
    for gp in sorted((policy_dir / "groups").glob("*.yml")):
        grp = _load(gp)
        name = grp.get("name", gp.stem)
        region = grp.get("region")
        if region not in regions:
            raise PolicyError(f"{gp}: region {region!r} has no policy file")
        reg = regions[region]
        settings = {k: v for k, (_, v) in SCHEMA.items()}
        sources = {k: "default" for k in SCHEMA}
        locked_by: dict[str, str] = {}
        for layer_name, layer in (("global", g), (f"region:{region}", reg), (f"group:{name}", grp)):
            for key, value in (layer.get("settings") or {}).items():
                if key in locked_by:
                    raise PolicyError(f"{layer_name} may not override {key!r}: locked by {locked_by[key]}")
                if key == "labels":
                    settings[key] = {**settings[key], **value}
                else:
                    settings[key] = value
                sources[key] = layer_name
            for key in layer.get("locked") or []:
                locked_by.setdefault(key, layer_name)
        out[name] = {"region": region, "settings": settings, "sources": sources}
    return out


# ------------------------------------------------------------------ rendering

def _localfile_win(channel: str, query: str) -> str:
    q = f"\n      <query>{escape(query)}</query>" if query else ""
    return f"    <localfile>\n      <location>{channel}</location>\n      <log_format>eventchannel</log_format>{q}\n    </localfile>\n"


# Ransomware decoys. The installers create these files in each folder below (skipping folders that
# do not exist); rules 100310/100311 isolate the endpoint when one is changed, deleted or renamed.
# Keep in step with agents/*/install-edr-agent.sh, agents/windows/Install-EDRAgent.ps1 and the rules.
DECOY_NAMES = ("!0000-edr-decoy.docx", "!0000-edr-decoy.pdf", "zzzz-edr-decoy.xlsx")
DECOY_DIRS = {
    "windows": (r"C:\Users\Public\Documents", r"C:\Users\*\Documents"),
    "linux": ("/root", "/home/*", "/srv", "/opt"),
    "freebsd": ("/root", "/home/*"),
    "darwin": ("/Users/Shared", "/Users/*/Documents"),
}


def _decoy_syscheck(os_name: str) -> str:
    # recursion_level 0: only the folder itself, so a busy home or profile tree costs nothing;
    # restrict: only the decoy files. macOS and FreeBSD have no real-time FIM (checked each scan).
    rt = ' realtime="yes"' if os_name in ("windows", "linux") else ""
    dirs = "".join(f'    <directories{rt} check_all="yes" recursion_level="0" restrict="edr-decoy">{escape(d)}</directories>\n'
                   for d in DECOY_DIRS[os_name])
    return f"  <syscheck>\n{dirs}  </syscheck>\n"


def _localfile(fmt: str, location: str) -> str:
    return f"    <localfile>\n      <log_format>{fmt}</log_format>\n      <location>{escape(location)}</location>\n    </localfile>\n"


def render_agent_conf(group: str, eff: dict) -> str:
    s = eff["settings"]
    lvl = s["telemetry.level"]
    sync_eps = s["sync.max_eps"] or SYNC_EPS[lvl]
    sync = f"    <synchronization>\n      <max_eps>{sync_eps}</max_eps>\n    </synchronization>\n"
    labels = "".join(f'      <label key="{escape(str(k))}">{escape(str(v))}</label>\n' for k, v in sorted(s["labels"].items()))
    rt = "".join(f'      <directories realtime="yes" whodata="yes" check_all="yes">{escape(p)}</directories>\n'
                 for p in s["fim.realtime"])
    sch = "".join(f'      <directories check_all="yes">{escape(p)}</directories>\n' for p in s["fim.scheduled"])
    common = (
        f"  <client_buffer>\n    <disabled>no</disabled>\n    <queue_size>{s['agent.queue_size']}</queue_size>\n"
        f"    <events_per_second>{s['agent.eps']}</events_per_second>\n  </client_buffer>\n"
        f"  <labels>\n      <label key=\"edr.group\">{escape(group)}</label>\n"
        f"      <label key=\"edr.region\">{escape(eff['region'])}</label>\n"
        f"      <label key=\"edr.telemetry\">{lvl}</label>\n{labels}  </labels>\n"
        f"  <syscheck>\n    <frequency>{s['fim.frequency_seconds']}</frequency>\n    <max_eps>{s['agent.eps']}</max_eps>\n"
        f"{sync}{rt}{sch}  </syscheck>\n"
        f"  <rootcheck>\n    <frequency>{s['rootcheck.frequency_seconds']}</frequency>\n  </rootcheck>\n"
        f"  <wodle name=\"syscollector\">\n    <disabled>no</disabled>\n    <interval>{s['inventory.interval']}</interval>\n"
        f"    <scan_on_start>yes</scan_on_start>\n    <packages>yes</packages>\n    <os>yes</os>\n"
        f"    <hotfixes>yes</hotfixes>\n    <ports all=\"no\">yes</ports>\n    <processes>{'yes' if lvl != 'minimal' else 'no'}</processes>\n"
        f"{sync}  </wodle>\n"
        f"  <sca>\n    <enabled>yes</enabled>\n    <scan_on_start>yes</scan_on_start>\n    <interval>{s['sca.interval']}</interval>\n  </sca>\n"
    )
    win = (_localfile_win("Security", WIN_SECURITY[lvl])
           + _localfile_win("Microsoft-Windows-Sysmon/Operational", WIN_SYSMON[lvl])
           + _localfile_win("Microsoft-Windows-Windows Defender/Operational", "")
           + _localfile_win("System", "Event/System[EventID=7045 or EventID=7040 or EventID=104]"))
    if lvl != "minimal":
        win += _localfile_win("Microsoft-Windows-PowerShell/Operational", "Event/System[EventID=4104]")
        win += _localfile_win("Microsoft-Windows-AppLocker/EXE and DLL", "")
    linux = _localfile("syslog", "/var/log/clamav/clamd.log") + _localfile("json", "/var/log/edr/velociraptor-events.json")
    if lvl != "minimal":
        linux += _localfile("audit", "/var/log/audit/audit.log")
    if s["container.monitoring"]:
        linux += _localfile("json", "/var/log/falco/events.json")
    bsd = _localfile("syslog", "/var/log/auth.log") + _localfile("syslog", "/var/log/clamav/clamd.log")
    if s["decoys.enabled"]:
        win += _decoy_syscheck("windows")
        linux += _decoy_syscheck("linux")
        bsd += _decoy_syscheck("freebsd")
    mac = ("    <localfile>\n      <location>macos</location>\n      <log_format>macos</log_format>\n"
           "      <query type=\"trace,log,activity\" level=\"info\">(process == \"sudo\") or (process == \"sshd\") or "
           "(process == \"XProtect\") or (subsystem == \"com.apple.TCC\")</query>\n    </localfile>\n")
    if s["decoys.enabled"]:
        mac += _decoy_syscheck("darwin")
    return (
        f"<!-- Generated by edrctl policy render for group {escape(group)}. Do not edit by hand. -->\n"
        f"<agent_config>\n{common}</agent_config>\n\n"
        f"<agent_config os=\"Windows\">\n{win}</agent_config>\n\n"
        f"<agent_config os=\"Linux\">\n{linux}</agent_config>\n\n"
        f"<agent_config os=\"FreeBSD\">\n{bsd}</agent_config>\n\n"
        f"<agent_config os=\"Darwin\">\n{mac}</agent_config>\n"
    )


def render(policy_dir: Path, out_dir: Path) -> dict[str, dict]:
    eff = resolve(policy_dir)
    out_dir = Path(out_dir)
    for group, e in eff.items():
        d = out_dir / group
        d.mkdir(parents=True, exist_ok=True)
        (d / "agent.conf").write_text(render_agent_conf(group, e))
        (d / "effective.json").write_text(json.dumps(e, indent=2, sort_keys=True) + "\n")
    return eff
