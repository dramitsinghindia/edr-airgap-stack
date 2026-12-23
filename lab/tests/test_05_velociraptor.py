"""Velociraptor through the relay: client enrolment, live IOC sweep, detection forwarded to Wazuh."""
import hashlib
import os

from lab import sh, vql, wait, wait_alert


def _client_id(host):
    rows = vql("SELECT client_id, os_info.hostname AS host FROM clients()")
    return next((r["client_id"] for r in rows if r.get("host") == host), None)


def test_client_enrolled_through_relay():
    cid = wait(lambda: _client_id("agent1"), 600, 10, what="Velociraptor client agent1")
    assert cid.startswith("C.")


def test_ioc_sweep_finds_planted_file_and_alerts():
    data = os.urandom(4096)
    digest = hashlib.sha256(data).hexdigest()
    sh("agent1", f"mkdir -p /srv/data && printf '%s' '{data.hex()}' | xxd -r -p > /srv/data/ioc-sample.bin 2>/dev/null "
                 f"|| python3 -c \"import sys;open('/srv/data/ioc-sample.bin','wb').write(bytes.fromhex('{data.hex()}'))\"")
    got = sh("agent1", "sha256sum /srv/data/ioc-sample.bin").stdout.split()[0]
    assert got == digest
    cid = _client_id("agent1")
    flow = vql(f"""SELECT collect_client(client_id='{cid}', artifacts='Custom.EDR.IOCSweep',
                   env=dict(IOCs='Type,Value\\nsha256,{digest}\\n', Globs='/srv/data/**')).flow_id AS flow_id FROM scope()""")
    flow_id = flow[0]["flow_id"]

    def hits():
        rows = vql(f"SELECT * FROM source(client_id='{cid}', flow_id='{flow_id}', artifact='Custom.EDR.IOCSweep/Files')")
        return rows if rows else None
    rows = wait(hits, 600, 10, what="IOC sweep results")
    assert rows[0]["SHA256"] == digest and rows[0]["OSPath"].endswith("ioc-sample.bin")
    a = wait_alert("sms1", "Custom.EDR.IOCSweep", "100801", timeout=300)
    assert a["data"]["hostname"] == "agent1"
