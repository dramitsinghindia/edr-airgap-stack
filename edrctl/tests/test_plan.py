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
    assert loc["a"].eps == 50 and loc["b"].eps >= loc["a"].eps                 # fair share, never below Wazuh's 50
    assert loc["a"].queue_size == 50000 and loc["b"].queue_size == 20000
    assert loc["a"].window == "22:00-06:00"
    # sms1 fails -> c moves to sms2; counts include the default 25 % growth
    assert p.sms_load["sms2"]["worst_case_endpoints"] == plan._grown(40, plan.DEFAULTS) + plan._grown(20, plan.DEFAULTS)
    assert loc["a"].planned_endpoints == 18 and loc["a"].max_endpoints > loc["a"].endpoints


def test_explicit_values_win():
    d = make()
    d["locations"][0].update(cap_kbps=32, telemetry="minimal", eps=70, window="22:00-06:00,13:00-14:00",
                             standby="sms2", sms="sms1")
    loc = plan.build(d).locations[0]
    assert (loc.cap_kbps, loc.telemetry, loc.eps, loc.sms, loc.standby) == (32, "minimal", 70, "sms1", "sms2")
    assert loc.window == "22:00-06:00,13:00-14:00"
    assert loc.derived == []


def test_auto_falls_back_to_minimal_then_refuses():
    d = make()
    d["locations"][0]["endpoints"] = 40                      # 40 endpoints on 16 kbit/s
    loc = plan.build(d).locations[0]
    assert loc.telemetry == "minimal"
    d["locations"][0]["endpoints"] = 200
    msg = problems(d)
    need = plan.min_cap_kbps(250, "minimal", {**plan.DEFAULTS})           # 200 + 25 % growth
    assert f"250 endpoints (incl. 25 % growth) need at least {need} kbit/s even at 'minimal'" in msg
    assert "cap of 16 kbit/s" in msg and "carries" in msg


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
    assert "exceeds its capacity of 50" in msg and "add an SMS" in msg
    assert "needs at least 4 SMS of capacity 50 with failover; the plan has 3" in msg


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
    assert eff["a"]["region"] == "sms3" and eff["a"]["settings"]["agent.eps"] == 50
    assert eff["a"]["sources"]["agent.eps"] == "group:a"
    report = (tmp_path / "plan.md").read_text()
    assert "| a | sms3* | sms1* | 14 | " in report and "| 64 | 16* |" in report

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
    # the shipped example plans cleanly, whatever its size
    data = plan.load(ROOT / "deployment" / "deployment.yml")
    assert len(p.sms) == len(data["sms"]) and len(p.locations) == len(data["locations"])
    assert plan.sizing(p)["indexer_node"]["count"] == len(data["indexers"])


def test_sizing_scales_with_retention():
    small = plan.sizing(plan.build(make(retention={"alerts_days": 90})))
    big = plan.sizing(plan.build(make(retention={"alerts_days": 400})))
    assert big["alerts_storage_gb"] > small["alerts_storage_gb"] * 4


def test_endpoint_count_is_optional():
    d = make()
    del d["locations"][0]["endpoints"]
    d["locations"][1]["endpoints"] = ""
    loc = {x.name: x for x in plan.build(d).locations}
    assert loc["a"].endpoints == plan.DEFAULTS["endpoints_per_location"] and "endpoints" in loc["a"].derived
    assert loc["b"].endpoints == plan.DEFAULTS["endpoints_per_location"]
    d["defaults"] = {"endpoints_per_location": 30}
    assert plan.build(d).locations[0].endpoints == 30


def test_growth_is_configurable():
    d = make(defaults={"growth_percent": 0})
    assert plan.build(d).locations[0].planned_endpoints == 14
    d = make(defaults={"growth_percent": 100})
    assert plan.build(d).locations[0].planned_endpoints == 28


def test_per_sms_capacity_and_balancing():
    d = make(sms=[{"name": "big", "address": "10.1.0.10", "capacity_endpoints": 4000},
                  {"name": "small", "address": "10.2.0.10", "capacity_endpoints": 1000}])
    for loc in d["locations"]:
        loc.pop("sms", None)
    p = plan.build(d)
    # balancing by free capacity puts the largest location on the larger SMS
    assert {x.name: x.sms for x in p.locations}["b"] == "big"
    assert p.sms_load["big"]["capacity_endpoints"] == 4000
    assert p.sms_load["small"]["room_endpoints"] == 1000 - p.sms_load["small"]["worst_case_endpoints"]
    assert "unknown keys" in problems(make(sms=[{"name": "s", "address": "10.1.0.10", "cpu": 8}]))


def test_traffic_and_sizing_model_overrides():
    base = plan.build(make())
    measured = plan.build(make(model={"events_per_day": {"standard": 2000}, "bytes_per_event": 120,
                                      "sms_endpoints_per_vcpu": 10}))
    a0, a1 = base.locations[0], measured.locations[0]
    assert a1.utilisation < a0.utilisation and a1.max_endpoints > a0.max_endpoints
    assert measured.traffic.events_per_day["minimal"] == 1500            # untouched levels keep their default
    assert plan.sizing(measured)["sms_nodes"]["sms2"]["vcpu"] >= plan.sizing(base)["sms_nodes"]["sms2"]["vcpu"]
    assert "model:" in problems(make(model={"bogus": 1}))
    assert "unknown levels" in problems(make(model={"events_per_day": {"huge": 1}}))


def test_eps_bounds_configurable():
    p = plan.build(make(defaults={"eps_min": 60, "eps_max": 80}))
    assert all(60 <= x.eps <= 80 for x in p.locations)
    assert "eps_min must not exceed" in problems(make(defaults={"eps_min": 90, "eps_max": 80}))
    assert "eps_min: must be at least 50" in problems(make(defaults={"eps_min": 5}))


def test_sms_needed():
    assert plan.sms_needed(1000, 1000) == 2          # failover needs a second SMS
    assert plan.sms_needed(5000, 1000) == 10
    assert plan.sms_needed(900, 1000, failover=False) == 1


def test_no_locations_yet_is_a_warning():
    p = plan.build(make(locations=[]))
    assert p.locations == [] and any("no locations yet" in w for w in p.warnings)


def test_scales_to_a_large_estate():
    import time
    sms = [{"name": f"sms{i}", "address": f"10.{i}.0.10", "capacity_endpoints": 4000} for i in range(1, 41)]
    locs = [{"name": f"site{i:04d}", "relay": f"172.{16 + i // 250}.{i % 250}.5", "lan": f"172.{16 + i // 250}.{i % 250}.0/24",
             "link_kbps": (64, 256, 2048)[i % 3], "endpoints": 25} for i in range(2000)]
    start = time.time()
    p = plan.build(make(sms=sms, locations=locs, indexers=["10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.15"]))
    assert time.time() - start < 10
    assert len(p.locations) == 2000 and len({x.sms for x in p.locations}) == 40
    loads = [v["planned_endpoints"] for v in p.sms_load.values()]
    assert max(loads) - min(loads) <= 32                  # balanced to within about one location
    assert plan.sizing(p)["endpoints"] == 50000


def test_branding_defaults_and_derived_names():
    p = plan.build(make())
    assert p.branding["product_name"] == "EDR" and p.branding["responder_service"] == "edr-responder"
    p = plan.build(make(branding={"product_name": "Kavach EDR", "short_name": "kavach"}))
    b = plan.branding_public(p)
    assert b == {"product_name": "Kavach EDR", "short_name": "kavach", "organisation": "",
                 "agent_display_name": "Kavach EDR agent", "responder_service": "kavach-responder",
                 "responder_description": "Kavach EDR response agent"}


@pytest.mark.parametrize("branding,expected", [
    ({"product_name": "x" * 37}, "product_name: 1-36 characters"),
    ({"product_name": 'Say "hi"'}, "product_name"),
    ({"short_name": "Kavach"}, "short_name"),
    ({"short_name": "k"}, "short_name"),
    ({"short_name": "kavach-edr"}, "short_name"),
    ({"report_header": "a\nb\nc\nd"}, "report_header: at most 3 lines of 40"),
    ({"report_footer": "x" * 51}, "report_footer: at most 2 lines of 50"),
    ({"logo": "missing.svg"}, "not found"),
    ({"logo": "logo.gif"}, "must be one of"),
    ({"colour": "blue"}, "branding: unknown keys"),
])
def test_branding_validation(branding, expected):
    assert expected in problems(make(branding=branding))


def test_branding_files_and_render(tmp_path):
    art = tmp_path / "art"
    art.mkdir()
    (art / "logo.png").write_bytes(b"\x89PNG fake")
    (art / "mark.svg").write_text("<svg/>")
    (art / "big.png").write_bytes(b"0" * 1_000_001)
    d = make(branding={"product_name": "Kavach EDR", "short_name": "kavach", "logo": "art/logo.png", "mark": "art/mark.svg"})
    p = plan.build(d, tmp_path)
    assert p.branding["report_logo"] == p.branding["logo"]          # PNG logo doubles as report logo
    assert "larger than 1 MB" in problems_in(make(branding={"logo": "art/big.png"}), tmp_path)
    plan.render(p, "d.yml", inventory_dir=tmp_path / "inv", configs_dir=tmp_path / "configs")
    gv = yaml.safe_load((tmp_path / "inv/group_vars/all/plan.yml").read_text())["edr_brand"]
    assert gv["logo"] == "../art/logo.png" and gv["product_name"] == "Kavach EDR"   # relative to the inventory
    pub = (tmp_path / "configs/branding.json").read_text()
    assert '"short_name": "kavach"' in pub and "logo" not in pub      # no file paths go to endpoints
    assert all(line.count('"') in (0, 4) for line in pub.splitlines())   # one key per line (installers use sed)


def problems_in(data, base) -> str:
    with pytest.raises(PlanError) as exc:
        plan.build(data, base)
    return "\n".join(exc.value.problems)


def test_example_branding_files_exist():
    p = plan.from_file(ROOT / "deployment" / "deployment.yml")
    for k in ("logo", "mark", "report_logo"):
        if p.branding[k]:
            assert Path(p.branding[k]).is_file()


def test_agent_buffer_covers_the_planned_outage():
    p = plan.build(make())
    for loc in p.locations:
        assert loc.outage_hours >= 24 and loc.queue_size <= plan.WAZUH_MAX_QUEUE
    # full telemetry produces more events: the buffer grows to keep the cover
    full = plan.build(make(defaults={"telemetry": "full"}, locations=[
        {"name": "x", "relay": "10.101.9.5", "lan": "10.101.9.0/24", "link_kbps": 100000, "endpoints": 5}]))
    assert full.locations[0].queue_size > 50000 and full.locations[0].outage_hours >= 24
    # a target beyond what Wazuh can buffer is planned at the maximum, with a warning
    long = plan.build(make(defaults={"telemetry": "full", "outage_hours": 200}, locations=[
        {"name": "x", "relay": "10.101.9.5", "lan": "10.101.9.0/24", "link_kbps": 100000, "endpoints": 5}]))
    assert long.locations[0].queue_size == plan.WAZUH_MAX_QUEUE
    assert any("covers about" in w for w in long.warnings)
    assert "outage_hours must be a positive" in problems(make(defaults={"outage_hours": 0}))


def test_auto_telemetry_keeps_outage_catch_up_short():
    # 13 endpoints on a 64 kbit/s link: 'standard' fits the cap, but after a 24 h outage its backlog would
    # take most of a day to send, so auto picks 'minimal'; a generous limit keeps 'standard'
    one = [{"name": "x", "relay": "10.101.9.5", "lan": "10.101.9.0/24", "link_kbps": 64, "endpoints": 13}]
    loc = plan.build(make(locations=one)).locations[0]
    assert loc.telemetry == "minimal" and loc.catchup_hours <= 8
    loc = plan.build(make(locations=one, defaults={"max_catchup_hours": 48})).locations[0]
    assert loc.telemetry == "standard" and loc.catchup_hours > 8
    # an explicit level is kept, with a warning
    one[0]["telemetry"] = "standard"
    p = plan.build(make(locations=one))
    assert p.locations[0].telemetry == "standard" and any("backlog takes about" in w for w in p.warnings)
