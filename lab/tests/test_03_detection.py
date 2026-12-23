"""Detection pipeline end to end, and custom rules through the Wazuh logtest API."""
import json
import uuid

import pytest
from lab import Api, indexer_search, sh, wait, wait_alert


def test_selftest_event_reaches_sms_and_global_index():
    marker = uuid.uuid4().hex
    sh("agent1", f"echo \"$(date '+%b %d %H:%M:%S') agent1 edr: edr-selftest: marker={marker}\" >> /var/log/edr-selftest.log")
    a = wait_alert("sms1", marker, "100001", timeout=300)
    assert a["agent"]["name"] == "agent1"
    labels = a["agent"].get("labels", {})
    assert labels.get("edr", {}).get("group") == "loc01-lowbw" or "loc01-lowbw" in json.dumps(labels), labels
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


WINDOWS_CASES = [
    ({"win": {"system": {"providerName": "Microsoft-Windows-Windows Defender", "eventID": "1116", "level": "3",
                         "channel": "Microsoft-Windows-Windows Defender/Operational", "severityValue": "WARNING",
                         "computer": "pc1"},
              "eventdata": {"threat Name": "Ransom:Win32/Test", "category Name": "Ransomware", "path": "C:\\x.exe"}}}, "100101"),
    ({"win": {"system": {"providerName": "Microsoft-Windows-Windows Defender", "eventID": "5001", "level": "4",
                         "channel": "Microsoft-Windows-Windows Defender/Operational", "severityValue": "INFORMATION",
                         "computer": "pc1"}, "eventdata": {}}}, "100102"),
    ({"win": {"system": {"providerName": "Service Control Manager", "eventID": "7045", "level": "4", "channel": "System",
                         "severityValue": "INFORMATION", "computer": "pc1"},
              "eventdata": {"serviceName": "PSEXESVC", "imagePath": "C:\\Windows\\PSEXESVC.exe"}}}, "100401"),
]


@pytest.mark.parametrize("event,rule", WINDOWS_CASES, ids=[c[1] for c in WINDOWS_CASES])
def test_windows_rules_logtest(event, rule):
    res = Api().call("PUT", "/logtest", body={"event": json.dumps(event), "log_format": "eventchannel",
                                               "location": "EventChannel"})
    out = res["data"]["output"]
    assert out.get("rule", {}).get("id") == rule, json.dumps(out)[:800]
