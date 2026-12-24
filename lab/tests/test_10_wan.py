"""How one location behaves on a bad WAN link (spec 2.14, 2.15, 4.11).

Three measurements on the relay's uplink, each written to .state/wan-*.json (CI keeps them as
artifacts; tools/wan_report.py turns them into docs/wan-measurements.md):

* impaired link: satellite-like delay, jitter and packet loss on top of the planned cap;
  every event must arrive, and we record how late;
* alert burst: a sudden burst of events drains at the planned event rate, inside the cap;
  we record the bytes each event costs on the wire;
* link outage: the WAN goes silent (packets dropped, no error back, as when an upstream
  router or radio fails) while the endpoint keeps producing events; when the link returns,
  every event must arrive and the backlog must drain inside the cap.

Run with LAB_TESTS=test_10_wan.py lab/run-e2e.sh (CI job "wan"). OUTAGE_S sets the outage length.
"""
import json
import os
import statistics
import time
import uuid
from datetime import datetime

import pytest
from lab import STATE, run, sh, wait

CAP_KBPS = int((STATE / "edr_cap_kbps").read_text())
OUTAGE_S = int(os.environ.get("OUTAGE_S", "900"))
RUN = uuid.uuid4().hex[:6]

# Appends numbered self-test lines at a steady rate; runs detached inside the endpoint container.
WRITER = r'''
import sys, time
prefix, n, rate = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
gap = 1.0 / rate if rate > 0 else 0.0
start = time.time()
with open("/var/log/edr-selftest.log", "a", buffering=1) as f:
    for i in range(n):
        if gap:
            delay = start + i * gap - time.time()
            if delay > 0:
                time.sleep(delay)
        stamp = time.strftime("%b %d %H:%M:%S")
        f.write(f"{stamp} agent1 edr: edr-selftest: marker={prefix}-{i} t={int(time.time() * 1000)}\n")
open(f"/tmp/{prefix}.done", "w").write(f"{n} {start} {time.time()}\n")
'''


def _wan():
    return sh("relay1", "ip -o -4 addr show | awk '$4 ~ /^10.20.0.30\\// {print $2}'").stdout.strip()


def _bytes():
    dev = _wan()
    rx, tx = sh("relay1", f"cat /sys/class/net/{dev}/statistics/rx_bytes /sys/class/net/{dev}/statistics/tx_bytes").stdout.split()
    return int(tx), int(rx)  # (uplink, downlink) seen from the location


def _write(prefix, n, rate):
    run("agent1", ["sh", "-c", "cat > /tmp/edr_writer.py"], stdin=WRITER)
    sh("agent1", f"setsid nohup python3 /tmp/edr_writer.py {prefix} {n} {rate} >/tmp/{prefix}.log 2>&1 &")


def _written(prefix):
    r = sh("agent1", f"cat /tmp/{prefix}.done 2>/dev/null || true").stdout.split()
    return (int(r[0]), float(r[1]), float(r[2])) if r else None


def _received(prefix):
    """Sequence numbers of the events that reached either SMS (the relay may fail over)."""
    seen = set()
    for svc in ("sms1", "sms2"):
        out = sh(svc, f"grep -o 'marker={prefix}-[0-9]*' /var/ossec/logs/alerts/alerts.json || true").stdout
        seen.update(int(x.rsplit("-", 1)[1]) for x in out.split())
    return seen


def _latencies(prefix):
    out = []
    for svc in ("sms1", "sms2"):
        r = sh(svc, f"grep -F 'marker={prefix}-' /var/ossec/logs/alerts/alerts.json || true").stdout
        for line in r.splitlines():
            try:
                a = json.loads(line)
            except json.JSONDecodeError:
                continue
            sent = int(a["full_log"].rsplit("t=", 1)[1]) / 1000
            got = datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
            out.append(got - sent)
    return out


def _ranges(missing):
    out, run_ = [], []
    for i in sorted(missing):
        if run_ and i != run_[-1] + 1:
            out.append((run_[0], run_[-1]))
            run_ = []
        run_.append(i)
    if run_:
        out.append((run_[0], run_[-1]))
    return out


def _agent_log_since(lines_before):
    log = sh("agent1", f"tail -n +{lines_before + 1} /var/ossec/logs/ossec.log").stdout
    keys = ("buffer", "Lost connection", "connect", "Connected", "Unable", "Trying", "Server unavailable", "flood")
    return [line for line in log.splitlines() if any(k in line for k in keys)][-80:]


def _agent_log_len():
    return int(sh("agent1", "wc -l < /var/ossec/logs/ossec.log").stdout.strip())


def _save(name, report):
    (STATE / f"wan-{name}.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


def _impair(delay_ms, jitter_ms, loss_pct):
    dev = _wan()
    for parent, handle in (("1:10", "10:"), ("1:30", "30:")):
        sh("relay1", f"tc qdisc del dev {dev} parent {parent} 2>/dev/null || true; "
                     f"tc qdisc add dev {dev} parent {parent} handle {handle} netem delay {delay_ms}ms {jitter_ms}ms "
                     f"loss {loss_pct}% limit 2000")


def _cut():
    """Silent outage: every packet in or out of the WAN side is dropped, nothing is rejected."""
    dev = _wan()
    for parent, handle in (("1:10", "10:"), ("1:30", "30:")):
        sh("relay1", f"tc qdisc del dev {dev} parent {parent} 2>/dev/null || true; "
                     f"tc qdisc add dev {dev} parent {parent} handle {handle} netem loss 100%")
    sh("relay1", f"tc qdisc add dev {dev} handle ffff: ingress && "
                 f"tc filter add dev {dev} parent ffff: protocol all prio 1 u32 match u32 0 0 action drop")


def _restore():
    dev = _wan()
    sh("relay1", f"tc qdisc del dev {dev} ingress 2>/dev/null || true; sh /etc/edr-shaper.sh")


@pytest.fixture(scope="module", autouse=True)
def settled():
    """Wait until agent1 delivers labelled events: it restarts once when its group config arrives."""
    probe = f"probe{RUN}"

    def ok():
        sh("agent1", f"echo \"$(date '+%b %d %H:%M:%S') agent1 edr: edr-selftest: marker={probe}-0 t=0\" >> /var/log/edr-selftest.log")
        time.sleep(10)
        for svc in ("sms1", "sms2"):
            r = sh(svc, f"grep -F 'marker={probe}-0' /var/ossec/logs/alerts/alerts.json | grep -c loc01-lowbw || true")
            if r.stdout.strip() not in ("", "0"):
                return True
        return False
    wait(ok, 1200, 5, what="agent1 to deliver labelled events")
    # After (re)starting, agents send inventory, configuration assessment and FIM state; on a slow link
    # that fills the cap for a while. Record how long, then measure on a quiet link.
    restarted = time.time()
    busy = None
    while time.time() - restarted < 3600:
        up0, _ = _bytes()
        time.sleep(60)
        up1, _ = _bytes()
        if (up1 - up0) * 8 / 60 / 1000 < CAP_KBPS * 0.3:
            busy = time.time() - restarted - 60
            break
    _save("startup", {"cap_kbps": CAP_KBPS, "endpoints": 2, "telemetry_level": "minimal",
                      "startup_busy_s": round(busy) if busy is not None else None})
    yield
    _restore()


def test_impaired_link_delivers_every_event():
    """600 ms delay, 50 ms jitter, 1 % loss (a congested satellite hop) on top of the cap."""
    prefix, n, rate = f"imp{RUN}", 300, 2.0
    _impair(600, 50, 1)
    try:
        up0, down0 = _bytes()
        t0 = time.time()
        _write(prefix, n, rate)
        wait(lambda: len(_received(prefix)) >= n, n / rate + 900, 10, what=f"{n} events over the impaired link")
        took = time.time() - t0
        up1, down1 = _bytes()
    finally:
        _restore()
    lat = sorted(_latencies(prefix))
    report = {
        "impairment": {"delay_ms": 600, "jitter_ms": 50, "loss_pct": 1}, "cap_kbps": CAP_KBPS,
        "events": n, "rate_eps": rate, "received": len(_received(prefix)), "duration_s": round(took),
        "latency_s": {"p50": round(statistics.median(lat), 2), "p95": round(lat[int(len(lat) * 0.95) - 1], 2),
                      "max": round(lat[-1], 2)},
        "uplink_kbps": round((up1 - up0) * 8 / took / 1000, 2), "downlink_kbps": round((down1 - down0) * 8 / took / 1000, 2),
    }
    _save("impaired", report)
    assert report["received"] == n
    assert report["uplink_kbps"] <= CAP_KBPS * 1.05


def test_alert_burst_drains_inside_the_cap():
    """1,000 events at once (a scan or a noisy incident) queue on the endpoint and drain at the planned rate."""
    prefix, n = f"burst{RUN}", 1000
    up0, down0 = _bytes()
    t0 = time.time()
    _write(prefix, n, 0)
    wait(lambda: len(_received(prefix)) >= n, 1800, 10, what=f"{n} burst events")
    took = time.time() - t0
    up1, down1 = _bytes()
    report = {
        "events": n, "cap_kbps": CAP_KBPS, "drain_s": round(took), "drain_eps": round(n / took, 2),
        "uplink_bytes": up1 - up0, "uplink_bytes_per_event": round((up1 - up0) / n),
        "uplink_kbps": round((up1 - up0) * 8 / took / 1000, 2), "downlink_kbps": round((down1 - down0) * 8 / took / 1000, 2),
    }
    _save("burst", report)
    assert len(_received(prefix)) == n
    assert report["uplink_kbps"] <= CAP_KBPS * 1.05


@pytest.mark.xfail(strict=False, reason="Wazuh 4.14 agents drop events while no manager is reachable "
                   "(measured, docs/wan-measurements.md, docs/gaps.md); XPASS means a newer agent fixed it")
def test_link_outage_loses_no_events():
    prefix, rate = f"out{RUN}", 3.0
    lead, tail = 60, 120                        # events before the cut and after the link returns
    n = int((lead + OUTAGE_S + tail) * rate)
    log0 = _agent_log_len()
    _write(prefix, n, rate)
    time.sleep(lead)
    cut_at = time.time()
    _cut()
    try:
        time.sleep(OUTAGE_S)
    finally:
        _restore()
    back_at = time.time()
    during_outage_log = _agent_log_since(log0)
    up0, _ = _bytes()
    wait(lambda: _written(prefix), tail + 120, 5, what="the writer to finish")
    written, w_start, w_end = _written(prefix)

    def all_in():
        return len(_received(prefix)) >= written
    try:
        wait(all_in, 900, 15, what=f"all {written} events after the outage")
    except AssertionError:
        pass
    drained_at = time.time()
    up1, _ = _bytes()
    got = _received(prefix)
    missing = set(range(written)) - got
    cut_seq = int((cut_at - w_start) * rate)
    report = {
        "outage_s": OUTAGE_S, "cap_kbps": CAP_KBPS, "rate_eps": rate, "written": written, "received": len(got),
        "lost": len(missing), "lost_ranges": _ranges(missing)[:50],
        "seq_at_cut": cut_seq, "seq_at_restore": int((back_at - w_start) * rate),
        "recovery_s": round(drained_at - back_at),
        "drain_uplink_kbps": round((up1 - up0) * 8 / max(drained_at - back_at, 1) / 1000, 2),
        "agent_log": _agent_log_since(log0) or during_outage_log,
    }
    _save("outage", report)
    assert not missing, f"{len(missing)} events lost: {report['lost_ranges'][:10]}"
    assert report["drain_uplink_kbps"] <= CAP_KBPS * 1.05
