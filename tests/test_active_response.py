"""Kernel-level tests of the Linux active-response scripts in network namespaces.

Topology: ns 'ep' (endpoint, 10.99.0.10) on a bridge with 'up' (upstream relay, 10.99.0.1)
and 'peer' (another host, 10.99.0.20). After isolation the endpoint must reach only 'up'.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AR = ROOT / "configs/wazuh/active-response"


def sh(*cmd, check=True, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, check=check, **kw)


def _ok():
    if os.geteuid() != 0 or not shutil.which("ip") or not (shutil.which("nft") or shutil.which("iptables")):
        return False
    r = sh("ip", "netns", "add", "edrprobe2", check=False)
    sh("ip", "netns", "del", "edrprobe2", check=False)
    return r.returncode == 0


pytestmark = pytest.mark.skipif(not _ok(), reason="needs root, iproute2, nftables and netns")


@pytest.fixture
def topo(tmp_path):
    names = ["ep", "up", "peer"]
    ips = {"ep": "10.99.0.10", "up": "10.99.0.1", "peer": "10.99.0.20"}
    sh("ip", "netns", "add", "edrbr")
    sh("ip", "-n", "edrbr", "link", "add", "br0", "type", "bridge")
    sh("ip", "-n", "edrbr", "link", "set", "br0", "up")
    for n in names:
        sh("ip", "netns", "add", f"edr{n}")
        sh("ip", "-n", "edrbr", "link", "add", f"v{n}", "type", "veth", "peer", "name", "eth0", "netns", f"edr{n}")
        sh("ip", "-n", "edrbr", "link", "set", f"v{n}", "master", "br0", "up")
        sh("ip", "-n", f"edr{n}", "addr", "add", ips[n] + "/24", "dev", "eth0")
        sh("ip", "-n", f"edr{n}", "link", "set", "eth0", "up")
        sh("ip", "-n", f"edr{n}", "link", "set", "lo", "up")
    ossec = tmp_path / "ossec"
    (ossec / "etc").mkdir(parents=True)
    (ossec / "logs").mkdir()
    (ossec / "var").mkdir()
    (ossec / "etc/ossec.conf").write_text("<ossec_config><client><server><address>10.99.0.1</address>"
                                          "</server></client></ossec_config>")
    yield ossec
    for n in names + ["br"]:
        sh("ip", "netns", "del", f"edr{n}", check=False)


def reach(src, dst):
    return sh("ip", "netns", "exec", f"edr{src}", "ping", "-c1", "-W1", dst, check=False).returncode == 0


def run_ar(ossec, script, message, *args):
    env = dict(os.environ, EDR_OSSEC_DIR=str(ossec), EDR_VELO_CONF="/nonexistent")
    return subprocess.run(["ip", "netns", "exec", "edrep", "sh", str(AR / script), *args], input=message,
                          capture_output=True, text=True, env=env, check=False)


@pytest.mark.skipif(not shutil.which("ping"), reason="ping missing")
def test_isolate_and_release(topo):
    assert reach("ep", "10.99.0.1") and reach("ep", "10.99.0.20")
    add = json.dumps({"version": 1, "command": "add", "parameters": {"extra_args": [], "alert": {}}})
    # execd answers the check_keys handshake with "continue"
    r = run_ar(topo, "isolate-host", add + "\n" + json.dumps({"command": "continue"}) + "\n")
    assert r.returncode == 0, r.stderr
    assert '"check_keys"' in r.stdout
    assert reach("ep", "10.99.0.1"), "upstream must stay reachable"
    assert not reach("ep", "10.99.0.20"), "other hosts must be blocked"
    assert not reach("peer", "10.99.0.10"), "inbound from other hosts must be blocked"
    log = (topo / "logs/active-responses.log").read_text()
    assert "action=isolate status=ok allowed=10.99.0.1" in log
    rel = json.dumps({"version": 1, "command": "add", "parameters": {"extra_args": ["release"], "alert": {}}})
    r = run_ar(topo, "isolate-host", rel + "\n")
    assert r.returncode == 0, r.stderr
    assert reach("ep", "10.99.0.20")
    assert "action=release status=ok" in (topo / "logs/active-responses.log").read_text()


def test_quarantine_and_restore(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl missing")
    ossec = tmp_path / "ossec"
    (ossec / "logs").mkdir(parents=True)
    victim = tmp_path / "evil.bin"
    victim.write_bytes(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    env = dict(os.environ, EDR_OSSEC_DIR=str(ossec))
    msg = json.dumps({"command": "add", "parameters": {"extra_args": ["quarantine"],
                      "alert": {"syscheck": {"path": str(victim)}}}})
    r = subprocess.run(["sh", str(AR / "edr-response")], input=msg + "\n", env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert not victim.exists()
    q = list((ossec / "quarantine").glob("*.q"))
    assert len(q) == 1 and b"EICAR" not in q[0].read_bytes(), "quarantined file must be encrypted"
    assert oct((ossec / "quarantine").stat().st_mode)[-3:] == "700"
    qid = q[0].stem
    r = subprocess.run(["sh", str(AR / "edr-response"), "restore", qid], env=env, capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert b"EICAR" in victim.read_bytes()
    log = (ossec / "logs/active-responses.log").read_text()
    assert "action=quarantine status=ok" in log and "action=restore status=ok" in log
