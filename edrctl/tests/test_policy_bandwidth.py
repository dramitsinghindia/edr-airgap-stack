import os
import shutil
import subprocess
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from edrctl import bandwidth, policy
from edrctl.errors import PolicyError


def write(p, text):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text))


@pytest.fixture
def pdir(tmp_path):
    d = tmp_path / "policies"
    write(d / "global.yml", """
        name: global
        settings:
          telemetry.level: standard
          agent.eps: 100
          fim.realtime: ["C:\\\\Windows\\\\System32\\\\drivers\\\\etc", "/etc"]
          labels: {org: drdo}
        locked: [fim.realtime]
    """)
    write(d / "regions/sms1.yml", """
        settings:
          bandwidth.cap_kbps: 16
          agent.eps: 50
        locked: [agent.eps]
    """)
    write(d / "groups/loc01-lowbw.yml", """
        region: sms1
        settings:
          telemetry.level: minimal
          labels: {site: loc01}
    """)
    return d


def test_inheritance_and_sources(pdir):
    eff = policy.resolve(pdir)["loc01-lowbw"]
    s = eff["settings"]
    assert s["telemetry.level"] == "minimal" and eff["sources"]["telemetry.level"] == "group:loc01-lowbw"
    assert s["agent.eps"] == 50 and eff["sources"]["agent.eps"] == "region:sms1"
    assert s["labels"] == {"org": "drdo", "site": "loc01"}
    assert s["bandwidth.cap_kbps"] == 16


def test_locked_override_rejected(pdir):
    write(pdir / "groups/rogue.yml", """
        region: sms1
        settings: {agent.eps: 900}
    """)
    with pytest.raises(PolicyError, match="locked by region:sms1"):
        policy.resolve(pdir)


def test_global_lock_applies_to_regions(pdir):
    write(pdir / "regions/sms1.yml", "settings: {fim.realtime: []}\n")
    with pytest.raises(PolicyError, match="locked by global"):
        policy.resolve(pdir)


@pytest.mark.parametrize("bad,msg", [
    ("settings: {telemetry.level: verbose}", "telemetry.level"),
    ("settings: {agent.eps: 5000}", "1..1000"),
    ("settings: {agent.eps: true}", "integer"),
    ("settings: {no.such: 1}", "unknown setting"),
    ("color: red", "unknown top-level"),
])
def test_validation(pdir, bad, msg):
    write(pdir / "groups/bad.yml", "region: sms1\n" + bad + "\n")
    with pytest.raises(PolicyError, match=msg):
        policy.resolve(pdir)


def test_render_is_wellformed_wazuh_xml(pdir, tmp_path):
    policy.render(pdir, tmp_path / "out")
    text = (tmp_path / "out/loc01-lowbw/agent.conf").read_text()
    root = ET.fromstring("<root>" + text + "</root>")
    blocks = root.findall("agent_config")
    assert {b.get("os") for b in blocks} == {None, "Windows", "Linux", "FreeBSD", "Darwin"}
    assert root.find("agent_config/client_buffer/events_per_second").text == "50"
    win = [b for b in blocks if b.get("os") == "Windows"][0]
    sec = [lf for lf in win.findall("localfile") if lf.find("location").text == "Security"][0]
    assert "EventID=4625" in sec.find("query").text          # minimal level keeps key events only
    assert not any(lf.find("location").text.endswith("PowerShell/Operational") for lf in win.findall("localfile"))


def test_budget_low_bandwidth_location():
    b = bandwidth.budget(link_kbps=64, cap_kbps=16, endpoints=14, level="minimal")
    assert b.ok(), b
    assert b.max_endpoints >= 14
    over = bandwidth.budget(link_kbps=64, cap_kbps=16, endpoints=14, level="full")
    assert not over.ok()
    with pytest.raises(ValueError):
        bandwidth.budget(64, 128, 1)
    assert round(bandwidth.transfer_hours(10, 32), 2) == 0.69


def test_shaper_scripts_syntax():
    relay = bandwidth.render_relay("eth0", 16)
    sms = bandwidth.render_sms("ens192", [{"name": "loc01", "relay_ip": "10.1.1.10", "cap_kbps": 16},
                                          {"name": "loc02", "relay_ip": "10.1.2.10", "cap_kbps": 48}])
    for script in (relay, sms):
        subprocess.run(["sh", "-n"], input=script, text=True, check=True)
    with pytest.raises(ValueError):
        bandwidth.render_relay("eth0; rm -rf /", 16)
    with pytest.raises(ValueError):
        bandwidth.render_sms("eth0", [{"relay_ip": "not-an-ip"}])


def _netns_ok():
    if os.geteuid() != 0 or not shutil.which("ip") or not shutil.which("tc"):
        return False
    r = subprocess.run(["ip", "netns", "add", "edrprobe"], capture_output=True, check=False)
    subprocess.run(["ip", "netns", "del", "edrprobe"], capture_output=True, check=False)
    return r.returncode == 0


@pytest.mark.skipif(not _netns_ok(), reason="needs root, iproute2 and network namespaces")
def test_shaper_applies_in_kernel():
    ns = "edrshape"
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        subprocess.run(["ip", "-n", ns, "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"], check=True)
        for script in (bandwidth.render_relay("veth0", 16),
                       bandwidth.render_sms("veth0", [{"name": "a", "relay_ip": "10.0.0.2", "cap_kbps": 16}])):
            subprocess.run(["ip", "netns", "exec", ns, "sh", "-s"], input=script, text=True, check=True)
            out = subprocess.run(["ip", "netns", "exec", ns, "tc", "class", "show", "dev", "veth0"],
                                 capture_output=True, text=True, check=True).stdout
            assert "rate 16Kbit" in out
    finally:
        subprocess.run(["ip", "netns", "del", ns], check=False)


def test_state_sync_is_rate_limited_by_level(pdir, tmp_path):
    # after a restart, inventory and FIM re-sync must not flood a low-bandwidth link (found in the e2e lab)
    eff = policy.render(pdir, tmp_path / "out")
    root = ET.fromstring("<root>" + (tmp_path / "out/loc01-lowbw/agent.conf").read_text() + "</root>")
    assert root.find("agent_config/wodle[@name='syscollector']/synchronization/max_eps").text == "1"
    assert root.find("agent_config/syscheck/synchronization/max_eps").text == "1"
    assert root.find("agent_config/syscheck/max_eps").text == "50"
    std = dict(eff["loc01-lowbw"], settings=dict(eff["loc01-lowbw"]["settings"], **{"telemetry.level": "standard"}))
    assert "<max_eps>5</max_eps>" in policy.render_agent_conf("x", std)
    std["settings"]["sync.max_eps"] = 3
    assert "<max_eps>3</max_eps>" in policy.render_agent_conf("x", std)


def test_ransomware_decoys_watched_per_os(pdir, tmp_path):
    eff = policy.render(pdir, tmp_path / "out")
    root = ET.fromstring("<root>" + (tmp_path / "out/loc01-lowbw/agent.conf").read_text() + "</root>")
    by_os = {}
    for block in root.findall("agent_config"):
        dirs = [d for d in block.findall("syscheck/directories") if d.get("restrict") == "edr-decoy"]
        if dirs:
            by_os[block.get("os")] = dirs
    assert set(by_os) == {"Windows", "Linux", "FreeBSD", "Darwin"}
    for os_name, dirs in by_os.items():
        assert all(d.get("recursion_level") == "0" for d in dirs)        # never a whole tree
        assert all((d.get("realtime") == "yes") == (os_name in ("Windows", "Linux")) for d in dirs)
    assert {d.text for d in by_os["Windows"]} == {r"C:\Users\Public\Documents", r"C:\Users\*\Documents"}
    off = dict(eff["loc01-lowbw"], settings=dict(eff["loc01-lowbw"]["settings"], **{"decoys.enabled": False}))
    assert "edr-decoy" not in policy.render_agent_conf("x", off)


def test_decoy_names_match_installers_and_rules():
    import re
    repo = Path(__file__).resolve().parents[2]
    rules = (repo / "configs/wazuh/rules/0900-edr_rules.xml").read_text()
    pattern = re.search(r'id="100310".*?<field name="syscheck.path" type="pcre2">\(\?i\)(.*?)</field>', rules, re.S).group(1)
    for name in policy.DECOY_NAMES:
        assert "edr-decoy" in name and re.search(pattern, "C:\\Users\\Public\\Documents\\" + name, re.I), name
        for installer in ("agents/linux/install-edr-agent.sh", "agents/macos/install-edr-agent.sh",
                          "agents/freebsd/install-edr-agent.sh", "agents/windows/Install-EDRAgent.ps1",
                          "lab/images/agent/entrypoint.sh"):
            assert f"'{name}'" in (repo / installer).read_text(), (installer, name)
