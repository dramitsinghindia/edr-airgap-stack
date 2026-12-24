"""ATT&CK detection cases (detections/cases/*.yml): turn each case into the telemetry an endpoint
would send, feed it through a real Wazuh manager's analysis engine, and grade what fired.

Windows cases become Sysmon / Security / System / Defender events, injected into analysisd's queue
exactly as remoted hands over an eventchannel message from a Windows agent. Linux cases become
syslog lines or Linux audit records (laid out and hex-encoded as auditd writes them), injected as
logcollector lines. The whole ruleset runs: Wazuh's own rules and ours, frequency rules included.
"""
from __future__ import annotations

import binascii
import json
import time
from pathlib import Path
from xml.sax.saxutils import escape

import yaml

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "detections" / "cases"
MIN_LEVEL = 7          # an alert below this level is not counted as a detection

CHANNELS = {
    "sysmon": ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational"),
    "security": ("Microsoft-Windows-Security-Auditing", "Security"),
    "system": ("Service Control Manager", "System"),
    "defender": ("Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational"),
    "powershell": ("Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational"),
}

# Fields a real Sysmon process-creation event always carries; a case gives only what matters.
SYSMON1_DEFAULTS = {
    "RuleName": "-", "UtcTime": "2026-12-24 10:00:00.000", "ProcessGuid": "{8f0a1d2c-0000-0000-0000-000000000001}",
    "ProcessId": "4242", "FileVersion": "-", "Description": "-", "Product": "-", "Company": "-",
    "CurrentDirectory": "C:\\Users\\analyst\\", "User": "LAB\\analyst", "LogonGuid": "{8f0a1d2c-0000-0000-0000-000000000002}",
    "LogonId": "0x3e7a1", "TerminalSessionId": "1", "IntegrityLevel": "Medium",
    "Hashes": "SHA256=1111111111111111111111111111111111111111111111111111111111111111",
    "ParentProcessGuid": "{8f0a1d2c-0000-0000-0000-000000000003}", "ParentProcessId": "1200",
    "ParentImage": "C:\\Windows\\explorer.exe", "ParentCommandLine": "C:\\Windows\\Explorer.EXE", "ParentUser": "LAB\\analyst",
}
AUDIT_SYSCALLS = {"execve": 59, "openat": 257, "rename": 82, "unlink": 87, "finit_module": 313, "init_module": 175,
                  "ptrace": 101, "chmod": 90}


def load_cases(directory: Path = CASES) -> list[dict]:
    cases = []
    for f in sorted(directory.glob("*.yml")):
        for c in yaml.safe_load(f.read_text()) or []:
            c["file"] = f.name
            cases.append(c)
    ids = [c["id"] for c in cases]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise ValueError(f"duplicate case ids: {sorted(dup)}")
    for c in cases:
        for k in ("id", "title") if c.get("benign") else ("id", "technique", "tactic", "title"):
            if not c.get(k):
                raise ValueError(f"{c.get('id')}: missing {k}")
        if ("windows" in c) == ("linux" in c):
            raise ValueError(f"{c['id']}: give exactly one of windows / linux")
    return cases


# Security-log events are logged at level 0 with the audit success / failure keyword, as Windows does.
AUDIT_FAILURE_IDS = {4625, 4771, 4776}


def _win_event(marker: str, source: str, event_id: int, data: dict, level: int | None = None,
               provider: str | None = None) -> dict:
    default_provider, channel = CHANNELS[source]
    provider = provider or default_provider
    keywords = "0x8000000000000000"
    if source == "security" and provider == default_provider:
        level = 0 if level is None else level
        keywords = "0x8010000000000000" if event_id in AUDIT_FAILURE_IDS else "0x8020000000000000"
    level = 4 if level is None else level
    if source == "sysmon" and event_id == 1:
        data = {**SYSMON1_DEFAULTS, **data}
        data.setdefault("OriginalFileName", data["Image"].rsplit("\\", 1)[-1].upper())
    fields = "".join(f"<Data Name='{k}'>{escape(str(v))}</Data>" for k, v in data.items())
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           f"<Provider Name='{provider}'/><EventID>{event_id}</EventID><Version>0</Version><Level>{level}</Level>"
           f"<Task>0</Task><Opcode>0</Opcode><Keywords>{keywords}</Keywords>"
           "<TimeCreated SystemTime='2026-12-24T10:00:00.000000000Z'/><EventRecordID>1</EventRecordID>"
           f"<Channel>{escape(channel)}</Channel><Computer>{marker}</Computer></System>"
           f"<EventData>{fields}</EventData></Event>")
    return {"Message": f"attack case {marker}", "Event": xml}


def _audit_value(v: str) -> str:
    """auditd quotes plain values and hex-encodes any with spaces, quotes or non-printable bytes."""
    if v and all(0x21 <= ord(ch) <= 0x7e and ch != '"' for ch in v):
        return f'"{v}"'
    return binascii.hexlify(v.encode()).decode().upper()


def _audit_record(spec: dict, serial: int) -> str:
    ts = f"{int(time.time())}.123:{serial}"
    exe = spec.get("exe", "/usr/bin/bash")
    comm = spec.get("comm", exe.rsplit("/", 1)[-1])[:15]
    syscall = spec.get("syscall", "execve")
    argv = spec.get("argv", [comm])
    uid = spec.get("uid", 0)
    recs = [f"type=SYSCALL msg=audit({ts}): arch=c000003e syscall={AUDIT_SYSCALLS[syscall]} success=yes exit=0 "
            f"a0=7ffd1 a1=7ffd2 a2=7ffd3 a3=0 items={2 if spec.get('path') else 1} ppid=1200 pid=4242 auid=1000 "
            f"uid={uid} gid={uid} euid={uid} suid={uid} fsuid={uid} egid={uid} sgid={uid} fsgid={uid} tty=pts0 ses=3 "
            f'comm="{comm}" exe="{exe}" subj=unconfined key="{spec["key"]}"']
    if syscall == "execve":
        recs.append(f"type=EXECVE msg=audit({ts}): argc={len(argv)} " +
                    " ".join(f"a{i}={_audit_value(a)}" for i, a in enumerate(argv)))
    recs.append(f'type=CWD msg=audit({ts}): cwd="{spec.get("cwd", "/root")}"')
    if spec.get("path"):
        recs.append(f'type=PATH msg=audit({ts}): item=0 name="{spec["path"]}" inode=393219 dev=08:01 mode=0100644 '
                    f'ouid=0 ogid=0 rdev=00:00 nametype={spec.get("nametype", "NORMAL")}')
    recs.append(f"type=PROCTITLE msg=audit({ts}): proctitle={binascii.hexlify(chr(0).join(argv).encode()).decode().upper()}")
    # logcollector (log_format audit) joins the records of one event into one line
    return " ".join(recs)


def messages(case: dict, n: int) -> tuple[str, list[str]]:
    """(marker, queue messages) for one case. The marker identifies its alerts in alerts.json."""
    if "windows" in case:
        w = case["windows"]
        marker = f"atk{n:03d}-{case['id']}"[:63]
        source = next(k for k in CHANNELS if k in w)
        evt = _win_event(marker, source, int(w[source]), w.get("data", {}), w.get("level"), w.get("provider"))
        msg = "f:[999] (win-lab) any->EventChannel:" + json.dumps(evt, separators=(",", ":"))
        return marker, [msg] * int(w.get("repeat", 1))
    lx = case["linux"]
    if "audit" in lx:
        out = []
        for k in range(int(lx.get("repeat", 1))):
            serial = 900000 + n * 100 + k
            out.append("1:/var/log/audit/audit.log:" + _audit_record(lx["audit"], serial))
        return f":{900000 + n * 100})", out
    marker = f"atk{n:03d}"
    line = f"Dec 24 10:00:00 {marker} {lx['log']}"
    return marker, [f"1:{lx.get('location', '/var/log/auth.log')}:{line}"] * int(lx.get("repeat", 1))


def _technique_match(case_t: str, ids: list[str]) -> bool:
    parent = case_t.split(".")[0]
    return any(i == case_t or i == parent or i.split(".")[0] == parent and "." not in case_t for i in ids)


def grade(case: dict, found: list[dict]) -> dict:
    hits = sorted(({"id": a["rule"]["id"], "level": int(a["rule"]["level"]), "description": a["rule"].get("description", ""),
                    "mitre": a["rule"].get("mitre", {}).get("id", [])} for a in found),
                  key=lambda h: -h["level"])
    uniq, seen = [], set()
    for h in hits:
        if h["id"] not in seen:
            seen.add(h["id"])
            uniq.append(h)
    if case.get("benign"):
        loud = [h for h in uniq if h["level"] >= MIN_LEVEL]
        return {k: case.get(k) for k in ("id", "title", "file")} | {
            "technique": "-", "tactic": "benign", "benign": True,
            "platform": "windows" if "windows" in case else "linux", "method": "replayed telemetry",
            "status": "false-positive" if loud else "quiet", "rule": (loud or [None])[0], "all_rules": uniq}
    expect = {str(r) for r in case.get("expect_rules", [])}
    good = [h for h in uniq if h["level"] >= MIN_LEVEL and (_technique_match(case["technique"], h["mitre"]) or h["id"] in expect)]
    loud = [h for h in uniq if h["level"] >= MIN_LEVEL]
    status = "detected" if good else ("alerted" if loud else "missed")
    best = (good or loud or uniq or [None])[0]
    return {k: case.get(k) for k in ("id", "technique", "tactic", "title", "file")} | {
        "platform": "windows" if "windows" in case else "linux", "method": "replayed telemetry",
        "status": status, "rule": best, "all_rules": uniq}
