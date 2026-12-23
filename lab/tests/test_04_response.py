"""Response over the shaped WAN: isolate keeps only the relay path, release restores (spec 7.10, 2.23)."""
import time

from lab import Api, sh, wait


def _peer_reachable(src="agent1", dst="10.30.0.22"):
    return sh(src, f"curl -s -m 5 http://{dst}:8081/ >/dev/null; echo $?", check=False).stdout.strip() == "0"


def _ar(agent_id, *arguments):
    # "!" addresses the agent-side script directly; "release" arrives as extra_args
    body = {"command": "!isolate-host", "alert": {"data": {"srcip": "10.30.0.22"}}}
    if arguments:
        body["arguments"] = list(arguments)
    return Api().call("PUT", "/active-response", {"agents_list": agent_id}, body=body)


def test_isolate_and_release_from_console():
    api = Api()
    aid = api.agent("agent1")["id"]
    assert _peer_reachable(), "peer must be reachable before isolation"
    started = time.time()
    _ar(aid)
    wait(lambda: not _peer_reachable(), 180, 3, what="isolation to take effect")
    elapsed = time.time() - started
    log = sh("agent1", "cat /var/ossec/logs/active-responses.log").stdout
    assert "action=isolate status=ok allowed=10.30.0.10" in log, log
    # the agent keeps talking to its SMS through the relay while isolated
    time.sleep(90)
    assert Api().agent("agent1")["status"] == "active"
    assert not _peer_reachable("agent2", "10.30.0.21"), "inbound from peers must be blocked"
    _ar(aid, "release")
    wait(_peer_reachable, 180, 3, what="release to take effect")
    print(f"isolation took effect in {elapsed:.0f}s over the shaped link")


def test_response_actions_are_alerted():
    wait(lambda: any("100700" == a["rule"]["id"] for a in _alerts("action=isolate")), 300, what="isolation alert")
    wait(lambda: any("100701" == a["rule"]["id"] for a in _alerts("action=release")), 300, what="release alert")


def _alerts(pat):
    from lab import alerts
    return alerts("sms1", pat)
