# Operations

## Daily

* Import and roll out the day's bundle - [offline-updates.md](offline-updates.md).
* Review alerts level 10+ in the Wazuh dashboard; hunt hits arrive as rule 100801.
* `edrctl report fleet --api https://<master>:55000 --ca .pki/root-ca.pem --target-version 4.14.12 --stale-days 3`
* `edrctl report unmanaged --api ... --inventory ad-computers.csv` (export: `Get-ADComputer -Filter * -Properties IPv4Address | Select Name,IPv4Address | Export-Csv ad-computers.csv`).

## Response

| Action | How |
|---|---|
| Isolate an endpoint (keeps relay/SMS path) | Dashboard > Active response, or `PUT /active-response?agents_list=<id>` with `{"command": "!isolate-host"}` (Windows: `!isolate-host.cmd`) |
| Release | Same, with `"arguments": ["release"]` |
| Kill process / quarantine file | `!edr-response` with `"arguments": ["kill"]` / `["quarantine"]`, or Velociraptor remediation artifacts |
| Restore from quarantine | On the endpoint: `edr-response restore <id>` (Linux) / `edr-response.ps1 -Action restore -Target <id>` |
| Block a hash everywhere | Add to an IOC CSV in `staging/feeds/`, ship in the next bundle; rules 100200/100203 alert and auto-quarantine |
| Live IOC sweep | Velociraptor (regional GUI) > Hunt > `Custom.EDR.IOCSweep` with the IOC CSV |
| Forensic collection | Velociraptor `Windows.KapeFiles.Targets`, `Generic.Collectors.File`, memory acquisition |

Automatic playbooks: alerts in group `edr_auto_isolate` (ransomware behaviour, LSASS access, IOC process hits)
isolate the endpoint for 24 h; `edr_auto_quarantine` (ClamAV detections, IOC file writes) quarantine the file.
Change in `configs/wazuh/manager/ossec.conf.j2` (`auto_isolate`, `auto_isolate_timeout`).

## WAN monitoring

On a relay: `tc -s class show dev <wan>` (bytes per class), `journalctl -u edr-sync` (sync runs, skips outside the
window), `edrctl repo status`. On an SMS: `tc -s class show dev <wan>` shows one class per location. A location
whose control class is constantly at its ceiling needs a lower telemetry level or a higher cap.

## Agent upgrades

See [offline-updates.md#agent-upgrades](offline-updates.md#agent-upgrades). Wazuh agents of an older minor version keep
working with the 4.14 manager; upgrade in waves by group.

## Disaster recovery

**RPO 24 h, RTO about 4 h** (spec 2.9).

1. Indexer: on the DR node, register the snapshot repository and restore the latest `nightly-*` snapshot.
2. Wazuh master: install the manager on the DR node with the Global inventory variables, restore
   `/var/ossec/etc` and `/var/ossec/api/configuration` from the newest `edr-config-*.tgz`, start it.
3. Point workers at the new master (`wazuh_master_address`), re-run `playbooks/sms.yml --tags wazuh_manager`.
4. Agents are unaffected: they talk to their SMS through the relays.
5. Velociraptor: each region is independent; restore `server.config.yaml` from `.pki/velociraptor/<sms>/` if an SMS is rebuilt.

Test the restore quarterly (spec 8.12).

## Backups

Nightly at 01:30 every node archives its configuration to `/var/backups/edr`; at 02:00 the Global node takes an indexer
snapshot into the shared snapshot repository (`/mnt/edr-snapshots`, replicated to DR storage). Keep 14 days locally.
