# Bandwidth

WAN links are 64 kbps to 1.5 Mbps. The design keeps EDR traffic to a fixed, small share of each link and makes
large transfers cross each link once, at night.

## What crosses the WAN

| Traffic | Direction | Size | Controls |
|---|---|---|---|
| Events and alerts (Wazuh) | location -> SMS | Filtered at the endpoint by telemetry level; zlib-compressed | `telemetry.level`, `agent.eps` per group |
| Keep-alives | location -> SMS | Under 1 KB per agent per notify interval | `notify_time` (60 s default; 300 s on low-bandwidth groups) |
| Hunting queries / results | both | Query runs on the endpoint; only matching rows return | Velociraptor `ops_per_second`, `max_rows` per hunt |
| Content (signatures, packages) | SMS -> relay | Delta of the day's bundle, once per location | rsync `--bwlimit`, transfer window, `--fuzzy` deltas |
| Agent packages | SMS -> relay | Once per location in the bundle | Never pushed per agent |

The relay's HTB shaper ([`edrctl shaper render-relay`](../edrctl/src/edrctl/bandwidth.py)) has three classes under the location cap:
control (Wazuh, Velociraptor; highest priority), interactive, and bulk (rsync). Bulk can only borrow what control
is not using, so content sync never delays alerts.

## Bursts after a restart

When an agent restarts (new group configuration, upgrade, reboot) it re-synchronises its software inventory and FIM
database with the manager. Unbounded, the first lab runs showed this burst filling a 32 kbit/s location for several
minutes. Alerts waited behind it, and agents gave up and reconnected (`Agent key already in use` on the SMS). The policy
renderer therefore caps state sync by telemetry level (`sync.max_eps`: 1 / 5 / 10 messages per second for minimal /
standard / full) and ties FIM's event rate to `agent.eps`.

Wazuh agents never send slower than 50 events per second (a lower `agent.eps` is raised to 50), which is
more than a slow location's whole cap. On slow links the relay's shaper is therefore what limits a
location, and its fq_codel queue shares the cap fairly between the endpoints' connections; a burst waits in
the network path, not in the agent's buffer. Measured figures for bursts, an impaired link and a link
outage: [wan-measurements.md](wan-measurements.md).

**Planning figure per event.** The lab measured 205 bytes on the wire per event for ~100-byte events
(each event is its own compressed, encrypted message inside the relay's TLS tunnel). Real events are larger, so
the planner uses 250; set `model: {bytes_per_event: ...}` from the PoC measurement.

**After agents restart** (new configuration, upgrade, reboot) they send inventory, configuration assessment
and file-monitoring state; in the lab this kept a 32 kbit/s location busy for about 3 minutes, and alerts
sent meanwhile were delayed. Plan configuration changes and upgrades for slow sites outside working hours.

**Link outages.** Measured in the lab (`docs/wan-measurements.md`): during a 15-minute silent outage about half of the events the endpoint produced never arrived. Events already on the wire when the link failed (about the first minute) were delivered afterwards; most of the rest were dropped by the Wazuh agent while it could not reach a manager. This is a limitation of the Wazuh agent, not of the relay. Protection on the endpoint (Defender, ClamAV, local rules, isolation, decoys) keeps working; file-integrity and inventory state is resynchronised on reconnect. While no SMS is reachable the relay refuses agent connections, so nothing is sent into the dead link. See [gaps.md](gaps.md) for the options.

## Planning a location

```console
$ edrctl bandwidth budget --link-kbps 64 --cap-kbps 16 --endpoints 14 --level minimal
avg_kbps 1.56   capacity_mb_day 172.8   demand_mb_day 16.9   max_endpoints 86   utilisation 0.10   OK
$ edrctl bandwidth budget --link-kbps 64 --cap-kbps 16 --endpoints 14 --level standard
avg_kbps 3.20   capacity_mb_day 172.8   demand_mb_day 34.6   max_endpoints 41   utilisation 0.20   OK
```

The per-endpoint figures behind these numbers are planning values. CI measures the real steady-state WAN traffic of
lab endpoints through a 32 kbit/s cap (`bandwidth-steady-state.json` in the e2e artifacts). Replace the planning
values with figures measured on the purchaser's own endpoints during the PoC (test 3 in [poc-atp.md](poc-atp.md)).

## Recommended settings

| Link | EDR cap | Telemetry level | Transfer window |
|---|---|---|---|
| 64 kbps | 16 kbps (25%) | minimal | 22:00-06:00 |
| 128-256 kbps | 32-64 kbps | standard | 22:00-06:00 |
| 512 kbps - 1.5 Mbps | 128-256 kbps | standard / full | 20:00-07:00 |

A daily delta bundle (signatures and CTI) is typically a few MB. At 16 kbps the night window carries about
57 MB, so one location receives a day's delta in well under an hour. A full bundle (first install, about 1 GB with
agent packages) should be carried to the relay on media or sent over several nights.
