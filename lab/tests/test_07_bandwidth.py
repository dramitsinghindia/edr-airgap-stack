"""Steady-state WAN use of a location, measured on the relay uplink (spec 2.14, 2.15)."""
import json
import time

from lab import STATE, sh

WINDOW = 300  # seconds of steady state
CAP_KBPS = int((STATE / "edr_cap_kbps").read_text())   # planned by edrctl from lab/deployment.yml


def _bytes():
    iface = sh("relay1", "ip -o -4 addr show | awk '$4 ~ /^10.20.0.30\\// {print $2}'").stdout.strip()
    rx, tx = sh("relay1", f"cat /sys/class/net/{iface}/statistics/rx_bytes /sys/class/net/{iface}/statistics/tx_bytes").stdout.split()
    return int(rx), int(tx)


def test_steady_state_traffic_within_cap():
    rx0, tx0 = _bytes()
    time.sleep(WINDOW)
    rx1, tx1 = _bytes()
    up, down = tx1 - tx0, rx1 - rx0
    endpoints = 2
    report = {
        "window_s": WINDOW, "endpoints": endpoints, "telemetry_level": "minimal",
        "uplink_bytes": up, "downlink_bytes": down,
        "uplink_kbps": round(up * 8 / WINDOW / 1000, 3), "downlink_kbps": round(down * 8 / WINDOW / 1000, 3),
        "per_endpoint_mb_day_up": round(up / endpoints / WINDOW * 86400 / 1e6, 3),
        "per_endpoint_mb_day_down": round(down / endpoints / WINDOW * 86400 / 1e6, 3),
        "cap_kbps": CAP_KBPS,
    }
    (STATE / "bandwidth-steady-state.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    assert report["uplink_kbps"] < CAP_KBPS and report["downlink_kbps"] < 64
    tc = sh("relay1", "tc -s class show dev $(ip -o -4 addr show | awk '$4 ~ /^10.20.0.30\\// {print $2}')").stdout
    assert "class htb 1:10" in tc
