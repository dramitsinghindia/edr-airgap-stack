# Kavach EDR user manual

For the people who configure, run and use Kavach EDR, the air-gapped EDR system: the **EDR administrator** (plans and
deploys the estate, keeps it healthy), the **update officer** (moves signed updates across the air gap),
**SOC analysts** (watch alerts, investigate, respond), **regional administrators** (look after one SMS
and its locations) and **site technicians** (install endpoints).

New to the system? Start with the [quick start](quick-start.md). Site staff who only install endpoints need the
one-page [endpoint installation guide](endpoint-installation-guide.md). Short answers and a glossary are in the
[FAQ](faq.md); every document is listed in the [documentation index](README.md). Command details are in the
[edrctl reference](edrctl-reference.md); design background in [architecture.md](architecture.md) and
[decisions.md](decisions.md).

**Names used in this manual.** Kavach EDR is built from open-source components. Users see the product
names; administrators occasionally need the component names (log files, service names, upstream
documentation):

| In this manual | Component | Seen by users as | Internal names kept (for updates) |
|---|---|---|---|
| console | Wazuh dashboard (OpenSearch Dashboards) | Kavach EDR title, logos, login page and reports | package and service `wazuh-dashboard` |
| manager | Wazuh manager on Global and every SMS | - | service `wazuh-manager`, `/var/ossec` |
| agent | Wazuh agent | "Kavach EDR agent" (Windows service display name, Linux unit description) | `WazuhSvc`, `wazuh-agent`, `ossec-agent` folder |
| response agent | Velociraptor client | service and binary `kavach-responder` | - |
| hunting console | Velociraptor server of each region | regional web console | service `velociraptor` on the SMS |
| indexer | Wazuh indexer (OpenSearch) | - | service `wazuh-indexer` |

The product name, short code and artwork are set in `deployment/deployment.yml` under `branding:`
([section 3](#3-configuring-the-deployment)); what is renamed and what is not is explained in
[branding.md](branding.md).

**Contents**

1. [The system in one page](#1-the-system-in-one-page)
2. [Roles and where they work](#2-roles-and-where-they-work)
3. [Configuring the deployment](#3-configuring-the-deployment)
4. [Endpoint policies](#4-endpoint-policies)
5. [Deploying](#5-deploying)
6. [Installing and managing endpoints](#6-installing-and-managing-endpoints)
7. [Daily operation for SOC analysts](#7-daily-operation-for-soc-analysts)
8. [Responding to an incident](#8-responding-to-an-incident)
9. [Threat hunting and forensics](#9-threat-hunting-and-forensics)
10. [Offline updates](#10-offline-updates)
11. [Bandwidth](#11-bandwidth)
12. [Reports, audit and health](#12-reports-audit-and-health)
13. [Troubleshooting](#13-troubleshooting)
14. [Reference](#14-reference)

---

## 1. The system in one page

```
 staging PC (outside) --USB/diode--> GLOBAL ------------------------------- INDEXER x1 or x3+
   builds signed bundles             manager, console, update repository         alert store
                                        |  cluster + content pull
                         +--------------+--------------+
                       SMS 1          SMS 2   ...    SMS n        (any number, one per region)
                 manager, hunting server, tunnel endpoint, update repository
                         |  TLS 1.3 mutual-auth tunnel, capped per location
                  relay (one per location): tunnel + update cache + traffic cap
                         |  LAN
                  endpoints: agent, response agent, Sysmon (Windows), Defender / ClamAV, Falco
```

* **Endpoints** talk only to their location's **relay**. The relay carries all EDR traffic of the location
  to its **SMS** through one encrypted tunnel, capped to the location's share of the WAN link, and serves
  updates from a local cache so each update crosses the WAN once.
* Each **SMS** analyses and responds for its region and keeps working if the link to Global is down. If an
  SMS fails, its relays switch to a **standby SMS**.
* **Global** holds the single console, the central policy and the master update repository. Alerts from
  every SMS are stored on the **indexer** nodes.
* **Updates** are built on an internet-connected staging PC, signed with the organisation's offline key,
  carried across the air gap and checked again at every tier.

## 2. Roles and where they work

| Role | Works on | Main tools |
|---|---|---|
| EDR administrator | offline admin host (inside the air gap) | `deployment/deployment.yml`, `edrctl plan`, `policies/`, Ansible |
| Update officer | staging PC, then the Global node | `edrctl bundle build`, `playbooks/offline-update.yml`, `edrctl repo` |
| SOC analyst | console (`https://<global>`), hunting console of each region (`https://<sms>:8889`) | alerts, active response, hunts |
| Site technician | endpoints at one location | the installer file from the relay ([endpoint installation guide](endpoint-installation-guide.md)) |
| Regional administrator | own SMS and its relays | console (own region only), `edrctl repo status`, `tc -s class show` |

Accounts: console users and roles are managed in the console (Security → Internal users / Roles, or
LDAP/SAML, see [security-hardening.md](security-hardening.md)). A regional role restricts a user to alerts
with `agent.labels.edr.region: <smsN>`.

## 3. Configuring the deployment

The size and shape of the estate are described in **one file**, `deployment/deployment.yml`, with the
location register in `deployment/locations.csv`. **No size is built in**: the number of SMS, indexer nodes,
locations and endpoints, and every capacity and traffic figure the planner uses, come from this file, and
the estate grows by adding rows or SMS and planning again. Everything else that depends on them (the Ansible
inventory, one policy per location, enrollment certificates, traffic shapers, the sizing report) is
generated from it. Change the file, check it, render, deploy.

```sh
edrctl plan check  deployment/deployment.yml          # validate and show the derived plan
edrctl plan render deployment/deployment.yml \
       --inventory ansible/inventories/production --policies policies --report docs/deployment-plan.md \
       --configs configs
git diff                                                  # review what changes
cd ansible && ansible-playbook playbooks/site.yml --ask-vault-pass
```

### 3.1 What can be configured

| Key | Meaning | Default |
|---|---|---|
| `name` | Name of the deployment (appears in reports) | `edr` |
| `branding.product_name` | Product name: console title, login page, reports, installer messages, endpoint service display names (max 36 characters) | `EDR` |
| `branding.short_name` | Short code for endpoint service and file names, e.g. `kavach` gives `kavach-responder` | `edr` |
| `branding.organisation` | Shown under the logo on the login page | empty |
| `branding.logo`, `branding.mark` | Wide logo (about 300 x 70) and square mark, SVG or PNG, at most 1 MB, path relative to the deployment file | stock artwork |
| `branding.report_logo` | PNG or JPG logo for PDF reports | `logo` if it is a PNG |
| `branding.report_header`, `branding.report_footer` | PDF report header (3 lines of 40 characters) and footer (2 lines of 50) | product name |
| `global.address` | Global node (central manager, console, update repository) | required |
| `dr.address` | DR node; leave out for no DR | none |
| `indexers` | Indexer node addresses (or `{name, address}`): **1** node for small estates, **3 or more** for production. Two is refused (no quorum). With 3+ nodes every alert is kept twice. | required |
| `sms` | List of `{name, address[, host][, capacity_endpoints]}`: **any number of Site Management Servers**, at least one. `host` is the Ansible host name (default `edr-<name>`); `capacity_endpoints` overrides the default capacity for that SMS (bigger hardware, bigger number). | required |
| `retention.alerts_days` | How long alerts are kept in the indexer | 400 |
| `retention.telemetry_days` | How long raw events are kept on the SMS | 180 |
| `defaults.cap_percent` | EDR share of each location's WAN link | 25 |
| `defaults.cap_min_kbps` / `cap_max_kbps` | Floor and ceiling for the derived cap (the cap never exceeds the link) | 16 / 512 |
| `defaults.max_utilisation` | Planned average use of a cap; the rest is kept for bursts, hunts and response | 0.6 |
| `defaults.telemetry` | `auto` (richest of standard/minimal that fits) or `minimal`, `standard`, `full` for every location | auto |
| `defaults.transfer_window` | When updates may cross location links, e.g. `22:00-06:00`, `22:00-06:00,13:00-14:00` or `always` | 22:00-06:00 |
| `defaults.notify_seconds` | Agent keep-alive interval used in planning | 60 |
| `defaults.endpoints_per_location` | Endpoint count assumed for a location that gives none | 10 |
| `defaults.growth_percent` | Room for growth: every check is made for this many more endpoints than listed, so endpoints can be added without re-planning | 25 |
| `defaults.sms_capacity_endpoints` | Endpoints one SMS may carry, **including** a failed neighbour's (per SMS: `capacity_endpoints`) | 1000 |
| `defaults.eps_min` / `eps_max` | Bounds of the derived per-agent event rate (Wazuh agents never send slower than 50/s) | 50 / 100 |
| `defaults.outage_hours` | WAN outage each agent's buffer must cover; the planner sizes `agent.queue_size` for it (Wazuh allows up to 100 000 events) and warns where it cannot | 24 |
| `defaults.max_catchup_hours` | After such an outage, the location's backlog must be sent within this; `telemetry: auto` picks a leaner level where needed, an explicit level gets a warning | 8 |
| `defaults.sync_bwlimit_percent` | Share of the cap that content sync may use inside its window | 75 |
| `model` | Traffic and sizing figures the planner uses (see 3.2); set them from your own measurements | built-in estimates |
| `locations` / `locations_csv` | The locations, listed in the file and/or in a CSV register | none yet (warning) |

**Per location** (a row of `locations.csv` or an entry under `locations`):

| Column | Meaning | If left empty |
|---|---|---|
| `name` | Location name; also the Wazuh agent group (lower-case letters, digits, `-`) | required |
| `relay` | Relay address that endpoints dial | required |
| `lan` | Location LAN, e.g. `10.101.1.0/24` (only this network may use the relay) | required |
| `link_kbps` | WAN link speed in kbit/s | required |
| `endpoints` | Number of endpoints (planned or actual) | `defaults.endpoints_per_location` |
| `sms` | Serving SMS | the SMS with most free capacity |
| `standby` | Failover SMS | the next SMS in the `sms` list |
| `cap_kbps` | EDR cap on the link | `cap_percent` of the link, within floor and ceiling |
| `telemetry` | `minimal`, `standard` or `full` | `defaults.telemetry` |
| `window` | Transfer window for updates | `defaults.transfer_window` |
| `eps` | Events per second each agent may send (at least 50; on slow links the relay's cap is the real limit) | the endpoint's share of the cap, within `eps_min`-`eps_max` |

### 3.2 The planning model

How much traffic an endpoint makes and how much hardware a node needs are estimates. They are defaults,
not limits; replace any of them under `model:` once you have your own figures (from the PoC, or the e2e
lab's `bandwidth-steady-state.json`):

| Key | Meaning | Default |
|---|---|---|
| `events_per_day` | Events per endpoint per day, by level, e.g. `{minimal: 1200, standard: 6500}` | minimal 1500, standard 8000, full 40000 |
| `bytes_per_event` | WAN bytes per event after compression and encryption | 180 |
| `keepalive_bytes` | WAN bytes per agent keep-alive | 400 |
| `inventory_bytes_per_day`, `velociraptor_idle_bytes_per_day` | Background traffic per endpoint | 150000, 120000 |
| `tunnel_overhead` | TLS/TCP overhead factor of the relay tunnel | 1.08 |
| `sms_endpoints_per_vcpu`, `sms_endpoints_per_gb_ram` | SMS sizing ratios (load includes a failed neighbour's) | 60, 30 |
| `indexer_events_per_day_per_vcpu`, `indexer_ram_gb_per_vcpu` | Indexer sizing ratios | 1000000, 2 |
| `alert_ratio`, `alert_doc_bytes`, `archive_event_bytes` | Alert volume and storage per event | 0.03, 1500, 400 |
| `disk_margin` | Free-space margin on data disks | 1.3 |

### 3.3 What the planner checks

`edrctl plan check` lists **every** problem at once and exits with code 2 if the plan cannot work:

| Problem reported | What to do |
|---|---|
| `N endpoints (incl. G % growth) need at least X kbit/s even at 'minimal' telemetry; the cap ... carries M` | Raise `cap_kbps` for that location (or `cap_percent`), upgrade the link, split the location, or lower `growth_percent` |
| `'standard' telemetry for N endpoints needs about X kbit/s, cap is Y` | Use `minimal` there, or raise the cap |
| `SMS smsN: E endpoints (incl. growth) if smsM fails exceeds its capacity of C` | Move locations, raise that SMS's `capacity_endpoints` (bigger hardware), or add an SMS |
| `the estate (E endpoints incl. growth) needs at least K SMS of capacity C with failover` | Add SMS until there are K, or raise capacities |
| `indexers: use 1 node, or 3 or more` | Add a third node or use one |
| `duplicate address`, `LANs ... overlap`, `not an IP address`, `unknown keys` | Correct the register |
| `sms 'x' is not defined` | Add the SMS to `sms`, or fix the location's `sms`/`standby` |

Warnings (shown but not fatal): only one SMS (no failover), a relay outside its LAN, no locations yet, a
very small cap.

The check also shows how much **room** is left: for each SMS, how many more endpoints it can take
(including failover), and for each location, how many endpoints its cap carries at its telemetry level.
The same figures are in `docs/deployment-plan.md`.

### 3.4 Growing and changing the estate

**Add endpoints at existing locations.** Nothing to do while the location's count stays within what its cap
carries (the `max` column) and the SMS has room; update the `endpoints` column when convenient and
re-plan, so the next check is accurate.

**Add locations.** Add rows to `locations.csv` (only `name`, `relay`, `lan` and `link_kbps` are required), then check and render.
New relays are created by `playbooks/relays.yml`; then **re-issue the SMS enrollment certificates**, which
name the relays each SMS serves:

```sh
rm .pki/sms*-enroll.pem .pki/sms*-enroll-key.pem
ansible-playbook playbooks/pki.yml && ansible-playbook playbooks/sms.yml --tags wazuh_manager
ansible-playbook playbooks/relays.yml --limit relay-loc071
```

**Add an SMS** (a new region, or when the check says the estate needs more). Add it to `sms`, move locations to it (set their `sms`) or leave the
planner to balance new locations; check, render, then `playbooks/pki.yml`, `playbooks/sms.yml --limit
edr-sms6`, and `playbooks/relays.yml` for the locations whose SMS or standby changed (the plan report marks
both). Endpoints follow their relay; nothing changes on them.

**Run small**: one indexer and one or two SMS are valid plans. With one SMS there is no failover; the
planner warns. **Run large**: add SMS and indexer nodes as the check requires; the planner handles
thousands of locations (a 2,000-location, 40-SMS plan is part of its tests).

**Roll out faster or slower**: relays are configured in batches of 10 and SMS one at a time by default;
change with `-e edr_relay_batch=25` (or `'20%'`) and `-e edr_sms_batch=2`.

**Change a location's bandwidth.** Set `cap_kbps` (or change `link_kbps` after a link upgrade), check,
render, `ansible-playbook playbooks/relays.yml --limit relay-<loc>` and `playbooks/sms.yml --tags shaper`.
Telemetry level and event rate follow automatically unless set explicitly.

**Change how long data is kept.** Edit `retention`, render, `ansible-playbook playbooks/indexer.yml`.

**Change the product name or artwork.** Edit `branding:` (replace the placeholder files in
`deployment/branding/`), render with `--configs configs`, then `ansible-playbook playbooks/global.yml` (console)
and `playbooks/sms.yml --tags velociraptor` (response agent names in new client configurations). Endpoints
pick up the new names the next time the installer runs (the branding file travels in the next bundle).

**Single indexer.** `indexers: [10.0.10.11]`: alerts are kept once; rely on the nightly snapshot to the DR
node for protection.

### 3.5 Files the planner writes

| File | Owner |
|---|---|
| `ansible/inventories/production/hosts.yml` | generated |
| `ansible/inventories/production/group_vars/all/plan.yml` | generated |
| `policies/groups/<location>.yml` | generated (one per location; removed when the location is removed) |
| `docs/deployment-plan.md` | generated sizing report: hardware per node, load per SMS with failover, budget per location |
| `configs/branding.json` | generated (with `--configs configs`): product and service names for the endpoint installers, shipped in every bundle |
| `ansible/inventories/production/endpoints.yml` | **yours**: hand-managed hosts (Linux endpoints) |
| `policies/global.yml`, `policies/regions/*.yml`, other files in `policies/groups/` | **yours** |
| `ansible/inventories/production/group_vars/*` (other files) | **yours**: versions, NTP, SIEM, secrets |

Generated files start with a "Generated by 'edrctl plan render'" line. Do not edit them: CI fails if they
differ from what the deployment file produces.

## 4. Endpoint policies

Endpoint behaviour is set in three layers, merged in this order: `policies/global.yml` (organisation),
`policies/regions/<sms>.yml` (region), `policies/groups/<group>.yml` (location or special group). A later
layer overrides an earlier one, except for keys the earlier layer lists under `locked`.

```yaml
# policies/global.yml
settings:
  fim.realtime: ["C:\\Windows\\System32\\drivers\\etc", /etc]
  sca.interval: 24h
locked: [fim.realtime, sca.interval]      # regions and locations cannot change these
```

Location group files are generated from the deployment plan (telemetry level, event rate, buffer, cap,
labels). Add your own groups by hand, for example for container hosts or servers that need `full`
telemetry: create `policies/groups/<name>.yml` with `region:` and `settings:`, and install those
endpoints with that group name.

| Setting | Meaning | Default |
|---|---|---|
| `telemetry.level` | `minimal`: key Security events, Sysmon process/driver/LSASS/registry events, Defender, service installs. `standard`: adds network and DNS (Sysmon 3, 22), file creation, PowerShell script blocks, AppLocker, Linux auditd. `full`: every event of those channels | standard |
| `agent.eps` | Events per second the agent sends (also the FIM event rate); 50 to 1000 | 100 |
| `agent.queue_size` | Agent buffer size in events (store-and-forward while the link is down) | 20000 |
| `sync.max_eps` | Inventory and FIM state sync rate; 0 = by level (1 / 5 / 10) | 0 |
| `fim.realtime` / `fim.scheduled` | Paths watched in real time / on schedule | - |
| `fim.frequency_seconds` | Scheduled FIM scan interval | 43200 |
| `inventory.interval` | Hardware/software/port inventory interval | 12h |
| `sca.interval` | Configuration assessment interval | 24h |
| `rootcheck.frequency_seconds` | Rootkit check interval | 43200 |
| `container.monitoring` | Collect Falco events (container hosts) | false |
| `decoys.enabled` | Watch the ransomware decoy files in real time ([section 8](#ransomware-decoys)) | true |
| `labels` | Extra labels on every alert of the group (e.g. `site`, `owner`) | - |

`edrctl policy render --policy-dir policies --out build/wazuh-groups` shows the effective settings and
where each came from (`effective.json`). The Ansible manager role (`roles/wazuh_manager`) renders and uploads them; agents receive
a new group configuration on their next check-in and restart once to apply it.

## 5. Deploying

The step-by-step procedure is in [deployment-runbook.md](deployment-runbook.md). In short:

1. Fill `deployment/deployment.yml` and `locations.csv`; `edrctl plan check`; `edrctl plan render ... --configs configs`.
2. Fill the secrets (`group_vars/all/vault.yml`, encrypt with `ansible-vault`).
3. `ansible-playbook playbooks/pki.yml` (internal CA and every certificate).
4. Import the first full bundle on Global ([section 10](#10-offline-updates)).
5. `ansible-playbook playbooks/site.yml`: indexers, Global, each SMS, relays, DR.
6. Install endpoints with the one-file installers from the relays ([section 6](#6-installing-and-managing-endpoints)).
7. Acceptance tests from [poc-atp.md](poc-atp.md).

## 6. Installing and managing endpoints

Each platform has **one installer file** that carries every endpoint component (agent, response agent,
Sysmon on Windows, configuration). Download it from the location relay at `http://<relay>:8080/agent/`
(the files arrive with every signed update bundle). The installer needs only **the relay address and the
enrollment password**: the relay tells it the location group and standby relay, and supplies the
per-location settings. Supported versions per platform are those of the Wazuh 4.14 agent, as listed in the
OS matrix of the specification (Table 4A).

| Platform | File | Command |
|---|---|---|
| Windows, Windows Server | `KavachEDR-Setup.exe` | Interactive: run it and enter the relay address and password. Silent (GPO startup script, SCCM, Intune): `KavachEDR-Setup.exe /S /RELAY=10.101.1.5 /PASSWORDFILE=\\dc\edr$\authd.pass` |
| Linux x86-64 / ARM64 (Debian/Ubuntu and RHEL-family) | `kavach-edr-agent-linux-x86_64.run` / `-linux-aarch64.run` | `sudo sh kavach-edr-agent-linux-x86_64.run --relay 10.101.1.5 --password-file authd.pass`; add `--containers` on Docker/Kubernetes hosts. Ansible: hosts in `endpoints.yml` with `agent_relay` (optionally `agent_group`), then `playbooks/agents-linux.yml` |
| macOS | `kavach-edr-agent-macos.run` | `sudo sh kavach-edr-agent-macos.run --relay ... --password-file ...` through MDM, with a PPPC profile granting Full Disk Access to the agent and `/usr/local/sbin/kavach-responder` |
| FreeBSD | `kavach-edr-agent-freebsd-amd64.run` | `sh kavach-edr-agent-freebsd-amd64.run --relay ... --password-file ...` (the agent package comes from the internal pkg mirror) |
| Kubernetes | - | Falco DaemonSet with `agents/kubernetes/falco-values.yaml`; the Linux installer on each node |

File names follow the product name and short code ([branding](branding.md)). Windows setup options:
`/RELAY=` (required), `/PASSWORDFILE=` or `/PASSWORD=` (required; the file keeps the password off the
command line), `/GROUP=` and `/STANDBY=` (only to override what the relay says), `/WHATIF` (show what
would be done, change nothing), `/S` (silent). Exit code 0 means installed, 2 a missing parameter, 1 a
failed installation; the log is in `C:\ProgramData\Kavach EDR\setup.log`. The `.run` files accept
the same options as the platform's installer script (`--help`), plus `--extract DIR` to unpack only.

Integrity: every file inside is checked against a SHA-256 list before anything runs, vendor signatures
(Microsoft, Wazuh, Velociraptor) are checked on Windows, and the installer files themselves are covered by
the bundle signature on their way to the relay. If the organisation has a code-signing certificate, the
Windows setup is signed during the bundle build (`EDR_CODESIGN_PFX`); otherwise Windows shows an "unknown
publisher" prompt in interactive use.

**Upgrade agents** when a bundle brings a new version: run the new installer file again during the
maintenance window (GPO/SCCM, or `agents-linux.yml`); it upgrades in place and keeps the endpoint's
identity. The file crosses each WAN link once, with the bundle.

**Moving an endpoint to another location**: run the installer again with the new relay (it picks up
the new location group from that relay).

**Removing an endpoint**: follow the removal steps in the
[endpoint installation guide](endpoint-installation-guide.md#remove), then delete the agent in the console
(Agents → Remove) so it no longer shows as disconnected.

**Step-by-step instructions for site staff** (what to download, commands, checks and common problems) are
in the [endpoint installation guide](endpoint-installation-guide.md); it can be printed and handed out.

**Finding machines without EDR**: `edrctl report unmanaged` against an Active Directory or CMDB export
([section 12](#12-reports-audit-and-health)).

## 7. Daily operation for SOC analysts

Open the console at `https://<global-address>` and sign in.

* **Security events** (Threat Hunting → Events): every alert from every region. Filter with
  `rule.groups: edr*` for this system's detections, `rule.level >= 10` for what needs attention,
  `agent.labels.edr.region: sms2` for one region, `agent.labels.site: loc014` for one location.
* **MITRE ATT&CK** view: the same alerts by tactic and technique.
* **Agents**: status per endpoint (active, disconnected, never connected), version, group.
* **Vulnerability detection**: CVEs per endpoint from the offline vulnerability feed.
* **Configuration assessment**: CIS benchmark results per endpoint.

**Severity.** Alert levels run from 0 to 15; this system's detections use:

| Level | Meaning | Examples |
|---|---|---|
| 13 | Act now; many trigger automatic isolation | ransomware, LSASS memory access, IOC process match |
| 12 | Investigate today | malware found, Defender disabled, lateral-movement service, C2 IOC hit, failed response |
| 10 | Review | brute force, WMI shell, configuration change, endpoint isolated |
| 3-8 | Information | device connected, hunt completed, endpoint released |

The full list of rules is in [section 14](#14-reference). Alert e-mails (level 12+) go to the SOC mailbox
and alerts are forwarded to the SIEM if configured.

**Triage routine:** open the alert, check the endpoint (Agents → agent: recent alerts, inventory,
vulnerabilities), decide: false positive (note it, and ask the administrator for a tuning rule), or
incident ([section 8](#8-responding-to-an-incident)).

## 8. Responding to an incident

| Action | How | What happens on the endpoint |
|---|---|---|
| **Isolate** | Console: Agents → agent → Active response → `isolate-host` (Windows endpoints: `win-isolate-host`) | Host firewall blocks all traffic except to its relay and SMS, so the EDR stays connected. Alert 100700. |
| **Release** | Same command with the argument `release` | Previous firewall state restored. Alert 100701. |
| **Kill the process / quarantine the file named in an alert** | Automatic for the rule groups below; or run `kill-process` / `quarantine-file` (Windows: `win-edr-response`) on that alert | Process ended, or file encrypted (AES-256) into the quarantine store where it cannot run. Alert 100702. |
| **Kill or quarantine anything else** | Hunting console of the region → the endpoint → shell artifact (`Linux.Sys.BashShell`, `Windows.System.PowerShell`) running `edr-response kill <pid\|path>` / `edr-response quarantine <path>` (Windows: `edr-response.ps1 -Action quarantine -Target <path>`) | Same as above, logged in the endpoint's `active-responses.log` and alerted |
| **Restore a quarantined file** | Same way, `edr-response list` then `edr-response restore <id>` (Windows: `-Action restore -Target <id>`) | File decrypted back to its original place |

From the command line (scripts, SOAR), the same through the manager API:

```sh
curl --cacert root-ca.pem -H "Authorization: Bearer $TOKEN" -X PUT \
  "https://<global>:55000/active-response?agents_list=017" \
  -H 'Content-Type: application/json' -d '{"command": "!isolate-host"}'
# release: -d '{"command": "!isolate-host", "arguments": ["release"]}'
# Windows endpoints: "!isolate-host.cmd"
```

On a 64 kbps location an action can take up to a minute to be confirmed in the console.

**Automatic response.** Alerts in group `edr_auto_isolate` (rules 100101, 100200, 100300, 100301, 100310,
100311, 100402) isolate the endpoint for 24 hours; alerts in `edr_auto_quarantine` (100150, 100203) quarantine the file.
Release early as above when the endpoint is clean.

**Block an indicator everywhere.** Add it to a CSV in `staging/feeds/` (`Type,Value,Source`, Type one of
`sha256`, `md5`, `ip`, `domain`) and ship it in the next bundle, or, for an urgent block, run
`edrctl ioc import --csv urgent.csv --out /tmp/ioc` on the admin host and copy the four `edr-ioc-*` files to
`/var/ossec/etc/lists/` on Global and every SMS, then restart the manager. Rules 100200-100203 alert (and
isolate or quarantine) on matches.

### Ransomware decoys

The installers place three hidden files in each user's Documents folder and in Public Documents on
Windows (in `/root`, each home folder, `/srv` and `/opt` on Linux): `!0000-edr-decoy.docx`,
`!0000-edr-decoy.pdf` and `zzzz-edr-decoy.xlsx`. The names sort first and last, where ransomware
usually starts. Nothing legitimate writes to them. The agent watches them in real time, and a change,
deletion or rename raises alert 100310/100311 (level 15) and isolates the endpoint. Opening or reading a
decoy is not reported.

* In the lab, changing a decoy isolated the endpoint in a few seconds over a 32 kbit/s link
  (`lab/tests/test_12_decoys.py`).
* Deleting a user profile, wiping a disk or restoring a whole folder from backup also changes them:
  expect alert 100310 then, check it is the planned work, and release the endpoint.
* To remove the EDR from an endpoint, stop the agent first, then delete the decoys
  ([endpoint guide](endpoint-installation-guide.md#remove)).
* For servers where decoys are not wanted, install with `/NODECOYS` (Windows) or `--no-decoys`
  (Linux, macOS, FreeBSD), and set `decoys.enabled: false` for their group.

**Typical ransomware case:** alert 100310/100300/100101 → endpoint isolated automatically → confirm in the
console → hunt for the same hash in the region ([section 9](#9-threat-hunting-and-forensics)) → collect
triage data → reimage or clean → release.

## 9. Threat hunting and forensics

Each region has its own hunting console: `https://<sms-address>:8889` (accounts are created by the
regional administrator: `velociraptor --config /etc/velociraptor/server.config.yaml user add <name> --role investigator`).

* **IOC sweep across a region:** Hunt Manager → New hunt → artifact `Custom.EDR.IOCSweep` → paste the IOC CSV
  and the folders to search. Matches appear in the hunt **and as alert 100801 in the Global console**, so
  all regions' results are seen in one place. Run the same hunt on each regional server for a full sweep.
* **Live investigation of one endpoint:** search the host → Collected artifacts → e.g.
  `Windows.System.Pslist`, `Windows.Network.Netstat`, `Generic.Forensic.Timeline`, `Linux.Sys.Pslist`.
* **Triage collection for forensics:** `Windows.KapeFiles.Targets` (event logs, registry, prefetch, MFT) or
  `Generic.Collectors.File`; download the result from the server. Memory: `Windows.Memory.Acquisition`.
* **Bandwidth:** hunts run on the endpoint and only results travel, but a large collection from a 64 kbps
  location takes hours: set the collection's rate limit and prefer targeted artifacts. Collection traffic
  shares the location's cap with alerts (alerts have priority).

## 10. Offline updates

Full procedure: [offline-updates.md](offline-updates.md). Daily routine of the update officer:

1. **Staging PC:** `staging/prepare.sh`, then
   `edrctl bundle build --sources staging/sources.yml --out /media/usb --key <KEYID> --base-manifest /media/usb/last-imported-manifest.json`.
   Carry the **delta** archive across (the full archive only the first time).
2. **Global:** `ansible-playbook playbooks/offline-update.yml -e bundle=/media/usb/<archive>`. A bundle that
   fails its signature or any file hash is rejected and logged; nothing is published.
3. **Test:** `... -e bundle_id=<id> -e promote_to=test`; check the test endpoints.
4. **Roll out:** `... -e promote_to=prod`, then per region `... -e promote_to=prod -e site=sms1` etc.
5. SMS pull within 30 minutes; relays pull in their transfer window at their sync limit; endpoints update
   from their relay (Defender every 4 hours, ClamAV via freshclam, vulnerability feed on Global). Each bundle
   also refreshes the installer files at `http://<relay>:8080/agent/`; run them again to upgrade agents.

Check progress anywhere with `edrctl repo status --root /srv/edr-repo`. Undo with
`edrctl repo rollback --channel prod [--site smsN]` on Global; tiers follow on their next sync.

## 11. Bandwidth

Each location's cap, telemetry level, event rate and transfer window come from the deployment plan
([section 3](#3-configuring-the-deployment)); `docs/deployment-plan.md` shows the planned use of every cap.
Background and figures: [bandwidth.md](bandwidth.md).

**When a link goes down** the endpoints keep protecting themselves and buffer their events; the relay
refuses them until it can reach an SMS again, so nothing is sent into a dead link. When the link returns,
the backlog is sent within the cap and new alerts from that location queue behind it: the plan's
*Outage cover* and *Catch-up* columns give both durations per location. Lab measurements (bursts, a
satellite-like link, a 15-minute outage): [wan-measurements.md](wan-measurements.md).

**Watching a link** (on the relay):

```sh
tc -s class show dev <wan-if>      # class 1:10 = alerts/control, 1:30 = updates; 'overlimits' = cap reached
journalctl -u edr-sync              # update transfers, skips outside the window
```

On an SMS, `tc -s class show dev <wan-if>` shows one class per location served.

**If a location is congested** (alerts arrive late, agents show as disconnected and reconnect): first check
the plan (`edrctl plan check`) with the real endpoint count; then lower `telemetry` for that
location, or raise `cap_kbps`; render and re-run the relay and SMS playbooks. A one-off planning check
without editing the plan: `edrctl bandwidth budget --link-kbps 64 --cap-kbps 16 --endpoints 20 --level minimal`.

## 12. Reports, audit and health

| Need | How |
|---|---|
| Agents by status and SMS, outdated and stale agents | `edrctl report fleet --api https://<global>:55000 --ca .pki/root-ca.pem --target-version 4.14.12 --stale-days 3` (exit code 1 if any) |
| Machines with no EDR agent | `edrctl report unmanaged --api ... --inventory ad-computers.csv` |
| Planned capacity and budgets | `docs/deployment-plan.md` (regenerated by `edrctl plan render`) |
| Specification compliance | `docs/compliance-matrix.md` |
| Scheduled PDF/CSV reports | console → Reporting / Explore → Reporting (PDF reports carry the configured logo, header and footer) |
| Who imported, promoted, rolled back or rejected an update | `edrctl audit verify /srv/edr-repo/audit.log` (detects any tampering), `edrctl audit export ... > audit.csv` |
| Who did what in the console | console → Security → Audit logs (indexer audit log) |
| Platform health | console → Server management → Status / Cluster; `/var/ossec/bin/cluster_control -l` on Global |

## 13. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Windows setup exits with code 2 | `/RELAY=` or the password option missing | Give both ([section 6](#6-installing-and-managing-endpoints)) |
| Windows setup exits with code 1 | The installation step failed | Read `C:\ProgramData\Kavach EDR\setup.log` |
| Installer says "package damaged" | Incomplete or altered download | Download the file again from `http://<relay>:8080/agent/` |
| Installer says "the relay publishes no location" | The relay has no `region/location.json` (relay playbook not run since this feature) | `ansible-playbook playbooks/relays.yml --limit relay-<location>`, or pass `/GROUP=` / `--group` |
| New endpoints at a new location fail to enroll ("Unable to verify server certificate" in the agent's `ossec.log`) | The SMS enrollment certificate does not yet name the new relay | Re-issue enrollment certificates ([3.4](#34-growing-and-changing-the-estate)) |
| Endpoint enrolls but stays "never connected" | Relay tunnel down, or the relay cannot reach its SMS on 11514-11515/18000 | On the relay: `systemctl status haproxy`, `journalctl -u haproxy`; firewall between relay and SMS |
| SMS log: `Agent key already in use` repeating | The endpoint reconnected while its old connection was still open, typically after a congested link | Clears by itself within about a minute; if frequent, the location is over budget: [section 11](#11-bandwidth) |
| Console shows "Timeout executing API request" for an action, but the action happened | The SMS confirms delivery to the endpoint over the slow location link | The API allows 60 s (`configs/wazuh/api/api.yaml`, applied by the manager role); if it still times out, the location link is congested ([11](#11-bandwidth)) |
| Alerts from one location arrive late | Cap reached (`overlimits` growing on class 1:10), or a backlog after an outage is still being sent (see *Catch-up* in `docs/deployment-plan.md`) | Lower telemetry or raise the cap ([11](#11-bandwidth)) |
| Endpoint cannot download updates from the relay (HTTP 403/404) | Request from outside the location LAN, or no bundle published yet | Check `lan` in the plan; `edrctl repo status` on the relay |
| `edrctl sync` prints `skipped: outside transfer window` | Normal outside the window | Wait, or run with `--force` |
| `edrctl sync` exits 2 with `hash mismatch` / `BAD signature` | The upstream copy is damaged or was tampered with; it was rejected and moved to `rejected/` | Check the upstream tier; the previous bundle stays published. Investigate the audit log. |
| `edrctl repo import` rejected a bundle | Wrong signing key, damaged media, or a delta whose base bundle is missing | `edrctl audit export` shows the reason; import the full archive |
| `edrctl plan check` refuses the plan | See [3.3](#33-what-the-planner-checks) | |
| CI fails "Deployment plan ... match it" | A generated file was edited by hand, or render was not re-run | Run `edrctl plan render` and commit the result |
| Console shows no data from an SMS | Filebeat on the SMS cannot reach the indexer | On the SMS: `filebeat test output`; certificates in `/etc/filebeat/certs` |
| Hunt results do not appear as alerts | Forwarder on the SMS stopped | `systemctl status velociraptor-forwarder`; `/var/log/edr/velociraptor-events.json` growing |
| Defender signatures old on a Windows endpoint | Scheduled task cannot reach the relay | `C:\ProgramData\EDR\defender-update.log`; task `Defender update` in the product's task folder (e.g. `\Kavach EDR\`) |
| Response agent not running on an endpoint | Service stopped, or the relay unreachable on port 8000 | Windows/Linux: service `<short>-responder` (e.g. `kavach-responder`); macOS `com.<short>.responder`; FreeBSD `<short>_responder` |

Logs: endpoints `C:\Program Files (x86)\ossec-agent\ossec.log` / `/var/ossec/logs/ossec.log`; SMS and
Global `/var/ossec/logs/ossec.log` and `cluster.log`; relay `journalctl -u haproxy -u nginx -u edr-sync`.

## 14. Reference

### Detection rules of this system

| Rule | Level | Detection | Automatic action |
|---|---|---|---|
| 100001 | 10 | EDR self-test event received end to end | - |
| 100100 | 12 | Defender: malware detected | - |
| 100101 | 13 | Defender: ransomware detected | isolate |
| 100102 | 12 | Defender: real-time or behaviour protection disabled (tampering) | - |
| 100103 | 10 | Defender: configuration changed | - |
| 100104 | 10 | Defender: attack surface reduction rule fired | - |
| 100105 | 12 | Defender: controlled folder access blocked a write | - |
| 100106 | 7 | Defender: signature update failed | - |
| 100150 | 12 | ClamAV: malware found (Linux, FreeBSD) | quarantine |
| 100200 | 13 | IOC: process started from a known-malicious file | isolate |
| 100201 | 12 | IOC: connection to a known-malicious IP | - |
| 100202 | 12 | IOC: DNS lookup of a known-malicious domain | - |
| 100203 | 13 | IOC: known-malicious file written | quarantine |
| 100300 | 13 | Ransomware behaviour: 25+ files modified in 60 s | isolate |
| 100301 | 12 | Ransomware preparation: shadow copies or recovery deleted | isolate |
| 100310 / 100311 | 15 | Ransomware decoy changed, deleted or renamed | isolate |
| 100400 | 10 | Brute force: repeated failed logons | - |
| 100401 | 12 | Lateral movement: remote execution service installed (PsExec and similar) | - |
| 100402 | 13 | Credential access: LSASS memory read | isolate |
| 100403 | 10 | Lateral movement: shell spawned by WMI | - |
| 100500 | 8 | Device control: new external device connected | - |
| 100501 | 8 | Device control: USB mass-storage device connected | - |
| 100600 | 10 | Tamper: EDR agent stopped | - |
| 100700 / 100701 | 10 / 8 | Response: endpoint isolated / released | - |
| 100702 | 10 | Response: file quarantined or process killed | - |
| 100703 | 12 | Response action failed | - |
| 100800 / 100801 | 3 / 12 | Hunt completed / detection in a hunt | - |
| 100900 / 100901 | 3 / 12 | Falco: container event / critical container event | - |

**ATT&CK technique rules** (101000-101117, `configs/wazuh/rules/0910-edr_attack_rules.xml`) cover
execution, persistence, privilege escalation, defense evasion, credential access, discovery, lateral
movement, command and control, exfiltration and impact on Windows and Linux. They raise alerts only.
Which technique each catches, tested on every change: [attack-coverage.md](attack-coverage.md); how
they are tested and how to add one: [detections.md](detections.md).

Wazuh's own rules (thousands, including Sysmon, Windows Security and Linux detections) also apply; the
rules above refine them where both match.

### Ports

| From | To | Port | Purpose |
|---|---|---|---|
| Endpoint | Relay | 1514, 1515 | Wazuh events, enrollment |
| Endpoint | Relay | 8000 | Velociraptor |
| Endpoint | Relay | 8080 | Updates and installer files (HTTP, files verified against checksums) |
| Relay | SMS | 11514, 11515, 18000 | Encrypted tunnel (mutual TLS) |
| Relay / SMS | SMS / Global | 22 | Update pull (SSH, read-only) |
| SMS | Global | 1516 | Wazuh cluster |
| SMS, Global | Indexer | 9200 | Alerts |
| Analysts | Global | 443, 55000 | Console, manager API |
| Analysts | SMS | 8889 | Velociraptor GUI |

### Scheduled jobs

| Where | Unit | When | Does |
|---|---|---|---|
| SMS, relay | `edr-sync.timer` | every 30 min | `edrctl sync` from the tier above (relays only inside their window) |
| Global, SMS, relay | `edr-repo-gc.timer` | daily | `edrctl repo gc --keep 3` |
| SMS, relay | `edr-shaper.service` | at boot | applies the traffic shaper |
| every server | backup timer | 01:30 | configuration backup to `/var/backups/edr` |
| Global | snapshot | 02:00 | indexer snapshot to the DR repository |

### Exit codes of edrctl

0 success · 1 the command found something that needs action (over budget, outdated or unmanaged endpoints)
· 2 error (invalid plan, verification failure, bad input). See [edrctl-reference.md](edrctl-reference.md).
