"""Ransomware decoys: changing one isolates the endpoint automatically, over the shaped WAN (spec 3.x, 7.12)."""
import json
import time

from lab import STATE, Api, alerts, sh, wait

DECOY = "/root/!0000-edr-decoy.docx"


def _peer_reachable(src="agent1", dst="10.30.0.22"):
    return sh(src, f"curl -s -m 5 http://{dst}:8081/ >/dev/null; echo $?", check=False).stdout.strip() == "0"


def _release(agent_id):
    Api().call("PUT", "/active-response", {"agents_list": agent_id},
               body={"command": "!isolate-host", "arguments": ["release"], "alert": {"data": {"srcip": "10.30.0.22"}}})


def test_decoys_are_watched():
    for name in ("!0000-edr-decoy.docx", "!0000-edr-decoy.pdf", "zzzz-edr-decoy.xlsx"):
        sh("agent1", f"test -s '/root/{name}' && test -s '/srv/{name}'")
    conf = sh("agent1", "cat /var/ossec/etc/shared/agent.conf").stdout
    assert 'restrict="edr-decoy"' in conf and "<directories realtime=\"yes\"" in conf, conf[-1500:]
    # the agent loads the group configuration, then real-time monitoring of the decoy folders starts
    wait(lambda: sh("agent1", "grep -q 'Real-time file integrity monitoring started' /var/ossec/logs/ossec.log",
                    check=False).returncode == 0, 600, what="real-time FIM")


def test_changed_decoy_isolates_endpoint():
    aid = Api().agent("agent1")["id"]
    wait(_peer_reachable, 300, 5, what="peer reachable before the test")
    time.sleep(30)                                   # let the FIM baseline settle after any restart
    started = time.time()
    sh("agent1", f"printf 'encrypted' >> '{DECOY}'")
    # the endpoint reports to whichever SMS its relay sends it to (after test_09 it may still be SMS 2)
    def decoy_alert():
        for svc in ("sms1", "sms2"):
            for a in alerts(svc, "edr-decoy.docx"):
                if a["rule"]["id"] == "100310" and a["agent"]["name"] == "agent1":
                    return a
        return None
    alert = wait(decoy_alert, 300, 5, what="alert 100310 for the changed decoy")
    alerted = time.time() - started
    try:
        wait(lambda: not _peer_reachable(), 300, 3, what="automatic isolation")
        isolated = time.time() - started
        log = sh("agent1", "cat /var/ossec/logs/active-responses.log").stdout
        assert "action=isolate status=ok" in log, log[-2000:]
        assert Api().agent("agent1")["status"] == "active", "the endpoint must stay connected while isolated"
    finally:
        _release(aid)
        wait(_peer_reachable, 300, 3, what="release")
    report = {"rule": alert["rule"]["id"], "level": alert["rule"]["level"], "alert_after_s": round(alerted, 1),
              "isolated_after_s": round(isolated, 1)}
    (STATE / "decoy-isolation.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report))
    assert int(alert["rule"]["level"]) == 15


def test_known_bad_file_written_is_quarantined():
    """A file whose SHA-256 is on the IOC list (lab/iocs.csv) is alerted (100203) and quarantined automatically."""
    path = "/srv/data/invoice-tool.bin"
    sh("agent1", f"printf 'kavach lab ioc test file\\n' > {path}")

    def ioc_alert():
        for svc in ("sms1", "sms2"):
            for a in alerts(svc, "invoice-tool.bin"):
                if a["rule"]["id"] == "100203" and a["agent"]["name"] == "agent1":
                    return a
        return None
    a = wait(ioc_alert, 300, 5, what="alert 100203 for the known-bad file")
    assert "T1105" in a["rule"]["mitre"]["id"]
    wait(lambda: sh("agent1", f"test -e {path}", check=False).returncode != 0, 300, 5, what="automatic quarantine")
    log = sh("agent1", "cat /var/ossec/logs/active-responses.log").stdout
    assert "action=quarantine status=ok" in log, log[-1500:]
