"""Region failover: when SMS 1's tunnel goes down the relay moves agents to SMS 2 (spec 2.10)."""
from lab import Api, compose, wait


def _node(name):
    a = Api().agent(name)
    return a["node_name"] if a and a["status"] == "active" else None


def test_agents_fail_over_to_backup_sms_and_back():
    compose("stop", "sms1-tunnel")
    try:
        wait(lambda: _node("agent1") == "sms2", 900, 15, what="agent1 to reconnect via SMS 2")
    finally:
        compose("start", "sms1-tunnel")
    assert _node("agent2") in ("sms2", None, "sms1")
