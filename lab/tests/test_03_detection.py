"""Detection pipeline end to end, and custom rules through the Wazuh logtest API."""
import json
import time
import uuid

import pytest
from lab import Api, alerts, indexer_search, run, sh, wait, wait_alert


def test_selftest_event_reaches_sms_and_global_index():
    marker = uuid.uuid4().hex
    seen = {}

    def write_and_find():
        # The agent restarts once when its group configuration arrives, and logcollector resumes at
        # the end of the file, so a line written during that restart is never read: write it again.
        # Labels from the group configuration reach the manager after that restart, so an early alert
        # may arrive without them; keep writing until a labelled one arrives (asset tagging, spec 8.x).
        sh("agent1", f"echo \"$(date '+%b %d %H:%M:%S') agent1 edr: edr-selftest: marker={marker}\" >> /var/log/edr-selftest.log")
        time.sleep(10)
        found = [a for a in alerts("sms1", marker) if a.get("rule", {}).get("id") == "100001"]
        if found:
            seen["alert"] = found[-1]
        return next((a for a in found if "loc01-lowbw" in json.dumps(a["agent"].get("labels", {}))), None)
    try:
        a = wait(write_and_find, 600, 5, what=f"labelled alert 100001 for marker {marker} on sms1")
    except AssertionError as exc:
        raise AssertionError(f"{exc}; last unlabelled alert: {json.dumps(seen.get('alert'))[:600]}") from None
    assert a["agent"]["name"] == "agent1"
    wait(lambda: indexer_search(marker) > 0, 300, what="alert in the Global indexer")


def test_fim_realtime_detection():
    name = f"/etc/edr-fim-{uuid.uuid4().hex[:8]}"
    sh("agent1", "sleep 1")
    wait(lambda: sh("agent1", "grep -q 'Real-time file integrity monitoring started' /var/ossec/logs/ossec.log",
                    check=False).returncode == 0, 600, what="FIM real-time started")
    sh("agent1", f"echo test > {name}")
    a = wait_alert("sms1", name, timeout=300)
    assert a["rule"]["id"] in ("554", "550"), a["rule"]


LOGTEST_CASES = [
    # (event, log_format, location, expected rule id)
    ("Dec 23 10:00:00 host edr: edr-selftest: marker=abc", "syslog", "/var/log/edr-selftest.log", "100001"),
    ("Dec 23 10:00:00 host clamd[123]: /home/u/x.exe: Win.Test.EICAR_HDB-1 FOUND", "syslog", "/var/log/clamav/clamd.log", "100150"),
    ("2026/12/23 10:00:00 edr-response: action=isolate status=ok allowed=10.30.0.10,", "syslog",
     "/var/ossec/logs/active-responses.log", "100700"),
    ("2026/12/23 10:00:00 edr-response: action=quarantine status=failed reason=x", "syslog",
     "/var/ossec/logs/active-responses.log", "100703"),
    (json.dumps({"edr_source": "velociraptor", "type": "flow_completed", "hostname": "pc1", "artifact": "Custom.EDR.IOCSweep/Files",
                 "severity": "high", "rule": "Custom.EDR.IOCSweep/Files", "rows": 1}), "json",
     "/var/log/edr/velociraptor-events.json", "100801"),
    (json.dumps({"output": "Shell spawned", "priority": "Critical", "rule": "Terminal shell in container",
                 "output_fields": {"evt.time": 1, "container.name": "web"}}), "json", "/var/log/falco/events.json", "100901"),
]


@pytest.mark.parametrize("event,fmt,location,rule", LOGTEST_CASES, ids=[c[3] for c in LOGTEST_CASES])
def test_custom_rules_logtest(event, fmt, location, rule):
    res = Api().call("PUT", "/logtest", body={"event": event, "log_format": fmt, "location": location})
    out = res["data"]["output"]
    assert out.get("rule", {}).get("id") == rule, json.dumps(out)[:800]
    if int(out["rule"]["level"]) >= 10 and not rule.startswith("1007"):
        assert out["rule"].get("mitre") or rule in ("100001", "100801", "100901"), out["rule"]


def _evt(marker, provider, event_id, level, channel, data):
    """An event as the Windows agent sends it: the rendered XML inside a JSON envelope."""
    from xml.sax.saxutils import escape
    fields = "".join(f"<Data Name='{k}'>{escape(v)}</Data>" for k, v in data.items())
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           f"<Provider Name='{provider}'/><EventID>{event_id}</EventID><Version>0</Version><Level>{level}</Level>"
           "<Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>"
           "<TimeCreated SystemTime='2026-12-23T10:00:00.000000000Z'/><EventRecordID>1</EventRecordID>"
           f"<Channel>{escape(channel)}</Channel><Computer>{marker}</Computer></System>"
           f"<EventData>{fields}</EventData></Event>")
    return {"Message": f"lab test event {marker}", "Event": xml}


DEFENDER = ("Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational")
SYSMON = ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
WINDOWS_CASES = [
    ((DEFENDER[0], 1116, 3, DEFENDER[1], {"Threat Name": "Ransom:Win32/Test", "Category Name": "Ransomware",
                                           "Severity Name": "Severe", "Path": "file:_C:\\x.exe"}), "100101"),
    ((DEFENDER[0], 5001, 4, DEFENDER[1], {}), "100102"),
    (("Service Control Manager", 7045, 4, "System",
      {"Service Name": "PSEXESVC", "Image Path": "C:\\Windows\\PSEXESVC.exe"}), "100401"),
    # Sysmon event 1: Wazuh ships 87 detection rules for this event; ours must still win
    ((SYSMON[0], 1, 4, SYSMON[1], {"Image": "C:\\Windows\\System32\\vssadmin.exe",
                                   "CommandLine": "vssadmin.exe Delete Shadows /All /Quiet",
                                   "ParentImage": "C:\\Users\\u\\x.exe", "User": "LAB\\u", "IntegrityLevel": "High",
                                   "Hashes": "SHA256=0000000000000000000000000000000000000000000000000000000000000000"}), "100301"),
    ((SYSMON[0], 10, 4, SYSMON[1], {"SourceImage": "C:\\Users\\u\\dump.exe",
                                    "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"}), "100402"),
]

# wazuh-logtest only runs the plain-log decoders, so Windows events are injected into analysisd's
# queue as eventchannel messages ('f'), exactly as remoted hands them over for a Windows agent.
_INJECT = ("import socket,sys;s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM);"
           "s.connect('/var/ossec/queue/sockets/queue');s.send(sys.stdin.buffer.read())")


@pytest.mark.parametrize("args,rule", WINDOWS_CASES, ids=[c[1] for c in WINDOWS_CASES])
def test_windows_rules(args, rule):
    marker = f"pc-{uuid.uuid4().hex[:12]}"
    msg = "f:[999] (win-lab) any->EventChannel:" + json.dumps(_evt(marker, *args), separators=(",", ":"))
    run("sms1", ["/var/ossec/framework/python/bin/python3", "-c", _INJECT], stdin=msg)
    a = wait_alert("sms1", marker, timeout=120)
    assert a["rule"]["id"] == rule, json.dumps(a)[:1500]
    assert a["data"]["win"]["system"]["computer"] == marker
