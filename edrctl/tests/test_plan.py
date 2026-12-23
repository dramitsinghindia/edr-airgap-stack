import copy
import shutil
from pathlib import Path

import pytest
import yaml

from edrctl import bandwidth, plan, policy
from edrctl.plan import PlanError

ROOT = Path(__file__).resolve().parents[2]

BASE = {
    "name": "t",
    "global": {"address": "10.0.0.10"},
    "indexers": ["10.0.0.11"],
    "sms": [{"name": "sms1", "address": "10.1.0.10"}, {"name": "sms2", "address": "10.2.0.10"},
            {"name": "sms3", "address": "10.3.0.10"}],
    "locations": [
        {"name": "a", "relay": "10.101.1.5", "lan": "10.101.1.0/24", "link_kbps": 64, "endpoints": 14},
        {"name": "b", "relay": "10.101.2.5", "lan": "10.101.2.0/24", "link_kbps": 1536, "endpoints": 40},
        {"name": "c", "relay": "10.101.3.5", "lan": "10.101.3.0/24", "link_kbps": 128, "endpoints": 20, "sms": "sms1"},
    ],
}


def make(**changes):
    d = copy.deepcopy(BASE)
    d.update(changes)
    return d


def problems(data) -> str:
    with pytest.raises(PlanError) as exc:
        plan.build(data)
    return "\n".join(exc.value.problems)


def test_derivations():
    p = plan.build(make())
    loc = {x.name: x for x in p.locations}
    assert loc["a"].cap_kbps == 16 and "cap_kbps" in loc["a"].derived          # 25 % of 64
    assert loc["b"].cap_kbps == 384                                              # 25 % of 1536, below the 512 ceiling
    assert loc["c"].sms == "sms1" and "sms" not in loc["c"].derived             # explicit
    # unassigned locations are balanced: the largest goes to an empty SMS first
    assert loc["b"].sms == "sms2" and loc["a"].sms == "sms3"
    # standby is the next SMS in the list (ring)
    assert (loc["c"].standby, loc["b"].standby, loc["a"].standby) == ("sms2", "sms3", "sms1")
    assert all(x.telemetry in ("standard", "minimal") for x in p.locations)     # never 'full' unless asked
    assert loc["a"].eps == 2 and loc["b"].eps > loc["a"].eps                   # fair share of the cap, floor 2
    assert loc["a"].queue_size == 50000 and loc["b"].queue_size == 20000
    assert loc["a"].window == "22:00-06:00"
    assert p.sms_load["sms2"]["worst_case_endpoints"] == 40 + 20                # sms1 fails -> c moves to sms2


def test_explicit_values_win():
    d = make()
    d["locations"][0].update(cap_kbps=32, telemetry="minimal", eps=7, window="22:00-06:00,13:00-14:00",
                             standby="sms2", sms="sms1")
    loc = plan.build(d).locations[0]
    assert (loc.cap_kbps, loc.telemetry, loc.eps, loc.sms, loc.standby) == (32, "minimal", 7, "sms1", "sms2")
    assert loc.window == "22:00-06:00,13:00-14:00"
    assert loc.derived == []


def test_auto_falls_back_to_minimal_then_refuses():
    d = make()
    d["locations"][0]["endpoints"] = 60                      # 60 endpoints on 16 kbit/s
    loc = plan.build(d).locations[0]
    assert loc.telemetry == "minimal"
    d["locations"][0]["endpoints"] = 200
    msg = problems(d)
    need = plan.min_cap_kbps(200, "minimal", {**plan.DEFAULTS})
    assert f"need at least {need} kbit/s even at 'minimal'" in msg and "cap is 16" in msg


def test_explicit_level_that_does_not_fit_is_refused():
    d = make()
    d["locations"][0].update(telemetry="full", endpoints=30)
    assert "'full' need about" in problems(d)


def test_min_cap_matches_budget():
    d = dict(plan.DEFAULTS)
    cap = plan.min_cap_kbps(25, "standard", d)
    assert bandwidth.budget(cap, cap, 25, "standard").utilisation <= d["max_utilisation"]
    assert bandwidth.budget(cap - 2, cap - 2, 25, "standard").utilisation > d["max_utilisation"]


@pytest.mark.parametrize("change,expected", [
    ({"indexers": ["10.0.0.11", "10.0.0.12"]}, "two nodes cannot keep a quorum"),
    ({"indexers": []}, "at least one indexer"),
    ({"sms": []}, "at least one Site Management Server"),
    ({"global": {}}, "global.address is required"),
    ({"surprise": 1}, "unknown top-level keys"),
    ({"defaults": {"cap_pct": 10}}, "defaults: unknown keys"),
    ({"defaults": {"telemetry": "max"}}, "defaults.telemetry"),
    ({"defaults": {"transfer_window": "night"}}, "transfer_window"),
])
def test_invalid_top_level(change, expected):
    assert expected in problems(make(**change))


@pytest.mark.parametrize("field,value,expected", [
    ("sms", "sms9", "sms 'sms9' is not defined"),
    ("standby", "sms9", "standby 'sms9' is not defined"),
    ("relay", "10.101.1.300", "not an IP address"),
    ("lan", "office", "not a network"),
    ("name", "Loc A", "lower-case letters"),
    ("link_kbps", "fast", "not a whole number"),
    ("telemetry", "max", "telemetry must be one of"),
    ("window", "nights", "window must be"),
    ("cap_kbps", 128, "exceeds link_kbps"),
    ("colour", "red", "unknown keys"),
])
def test_invalid_location(field, value, expected):
    d = make()
    d["locations"][0][field] = value
    assert expected in problems(d)


def test_all_problems_reported_together():
    d = make(indexers=["10.0.0.11", "10.0.0.12"])
    d["locations"][1]["relay"] = d["locations"][0]["relay"]
    d["locations"][2]["lan"] = "10.101.0.0/16"
    msg = problems(d)
    assert "quorum" in msg and "duplicate address: 10.101.1.5" in msg and "overlap" in msg


def test_standby_same_as_parent_refused():
    d = make()
    d["locations"][0].update(sms="sms1", standby="sms1")
    assert "standby must differ" in problems(d)


def test_sms_overload_with_failover_refused():
    d = make(defaults={"sms_capacity_endpoints": 50})
    msg = problems(d)
    assert "exceeds sms_capacity_endpoints 50" in msg and "add an SMS" in msg


def test_single_sms_has_no_standby_and_warns():
    p = plan.build(make(sms=[{"name": "sms1", "address": "10.1.0.10"}]))
    assert {x.standby for x in p.locations} == {""}
    assert any("only one SMS" in w for w in p.warnings)


def test_csv_register(tmp_path):
    (tmp_path / "locs.csv").write_text(
        "Name,Relay,LAN,Link_kbps,Endpoints,SMS,Standby,Cap_kbps,Telemetry,Window,EPS\n"
        "d,10.101.4.5,10.101.4.0/24,256,12,sms2,,,minimal,,\n"
        "e,10.101.5.5,10.101.5.0/24,64,5,,,,,,\n")
    d = make(locations_csv="locs.csv")
    (tmp_path / "deployment.yml").write_text(yaml.safe_dump(d))
    p = plan.from_file(tmp_path / "deployment.yml")
    loc = {x.name: x for x in p.locations}
    assert set(loc) == {"a", "b", "c", "d", "e"}
    assert loc["d"].sms == "sms2" and loc["d"].telemetry == "minimal" and loc["d"].link_kbps == 256


def test_render_writes_consistent_files(tmp_path):
    pol = tmp_path / "policies"
    shutil.copytree(ROOT / "policies", pol)
    for f in (pol / "groups").glob("loc*.yml"):
        f.unlink()
    (pol / "groups" / "old-location.yml").write_text("# Generated by 'edrctl plan render' from x\nregion: sms1\n")
    p = plan.build(make())
    plan.render(p, "deployment.yml", tmp_path / "inv", pol, tmp_path / "plan.md")

    inv = yaml.safe_load((tmp_path / "inv/hosts.yml").read_text())["all"]["children"]
    assert set(inv["sms"]["hosts"]) == {"edr-sms1", "edr-sms2", "edr-sms3"}
    relay = inv["relays"]["hosts"]["relay-a"]
    assert relay["parent_sms"] == "edr-sms3" and relay["standby_sms"] == "edr-sms1"
    assert relay["edr_cap_kbps"] == 16 and relay["edr_sync_bwlimit_kbps"] == 12
    assert relay["relay_allowed_networks"] == ["10.101.1.0/24"]
    assert inv["dr"]["hosts"] == {}
    gv = yaml.safe_load((tmp_path / "inv/group_vars/all/plan.yml").read_text())
    assert gv["alert_retention_days"] == 400
    assert (tmp_path / "inv/endpoints.yml").exists()

    assert not (pol / "groups" / "old-location.yml").exists()          # stale generated file removed
    assert (pol / "groups" / "k8s-nodes-sms1.yml").exists()            # hand-written group kept
    eff = policy.resolve(pol)
    assert eff["a"]["region"] == "sms3" and eff["a"]["settings"]["agent.eps"] == 2
    assert eff["a"]["sources"]["agent.eps"] == "group:a"
    report = (tmp_path / "plan.md").read_text()
    assert "| a | sms3* | sms1* | 14 | 64 | 16* |" in report

    # re-rendering keeps hand-edited files and gives identical output
    (tmp_path / "inv/endpoints.yml").write_text("# mine\n")
    before = (tmp_path / "inv/hosts.yml").read_text()
    plan.render(p, "deployment.yml", tmp_path / "inv", pol)
    assert (tmp_path / "inv/endpoints.yml").read_text() == "# mine\n"
    assert (tmp_path / "inv/hosts.yml").read_text() == before


def test_render_refuses_policy_that_breaks_a_lock(tmp_path):
    pol = tmp_path / "policies"
    (pol / "regions").mkdir(parents=True)
    (pol / "global.yml").write_text("settings: {agent.eps: 100}\nlocked: [agent.eps]\n")
    with pytest.raises(policy.PolicyError, match="locked"):
        plan.render(plan.build(make()), "d.yml", policy_dir=pol)


def test_production_example_plans():
    p = plan.from_file(ROOT / "deployment" / "deployment.yml")
    assert len(p.sms) == 5 and len(p.locations) == 70 and sum(x.endpoints for x in p.locations) == 1000
    sz = plan.sizing(p)
    assert sz["indexer_node"]["count"] == 3 and sz["indexer_node"]["replicas"] == 2


def test_sizing_scales_with_retention():
    small = plan.sizing(plan.build(make(retention={"alerts_days": 90})))
    big = plan.sizing(plan.build(make(retention={"alerts_days": 400})))
    assert big["alerts_storage_gb"] > small["alerts_storage_gb"] * 4
