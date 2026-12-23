"""Endpoints enrol through the relay tunnel, land on their region's SMS and get group policy."""
import json
import re

from lab import STATE, Api, sh, wait


def _active(name):
    a = Api().agent(name)
    return a if a and a["status"] == "active" else None


def test_agents_enrolled_and_active_via_relay():
    for name in ("agent1", "agent2"):
        a = wait(lambda n=name: _active(n), 600, what=f"{name} active")
        assert a["node_name"] == "sms1", a
        assert "loc01-lowbw" in a.get("group", []), a


def test_agent_connects_to_relay_only():
    out = sh("agent1", "grep -E 'Connected to the server|Connected to enrollment service' /var/ossec/logs/ossec.log").stdout
    assert "10.30.0.10" in out, out


def _norm(xml: str) -> str:
    return "".join(re.sub(r"<!--.*?-->", "", xml, flags=re.S).split())


def test_group_policy_applied():
    # the agent must hold exactly the configuration rendered from policies/ (edrctl policy render)
    want = _norm((STATE / "shared/loc01-lowbw/agent.conf").read_text())

    def synced():
        return _norm(sh("agent1", "cat /var/ossec/etc/shared/agent.conf", check=False).stdout) == want
    wait(synced, 600, what="group agent.conf on agent1")
    conf = sh("agent1", "cat /var/ossec/etc/shared/agent.conf").stdout
    loc = json.loads((STATE / "plan.json").read_text())["plan"]["locations"][0]   # planned by edrctl
    assert f"<events_per_second>{loc['eps']}</events_per_second>" in conf
    assert 'key="edr.telemetry">minimal<' in conf and 'key="site">loc01-lowbw<' in conf


def test_agent_version_reported():
    a = Api().agent("agent1")
    assert a["version"].endswith("4.14.12"), a
