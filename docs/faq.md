# Frequently asked questions

## General

**What is Kavach EDR?**
An endpoint detection and response system for networks without internet access. It detects and blocks
threats on Windows, Linux, macOS, FreeBSD and container hosts, lets analysts investigate and respond from one
console, and is kept up to date with signed offline update bundles. It is built from proven open-source
components ([THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)) plus its own control tool, `edrctl`.

**Does any part need the internet?**
Only the staging PC, which sits outside the air gap and builds the update bundles. Everything inside works
offline; bundles cross by removable media or a one-way data diode.

**How large can it grow?**
There is no built-in limit. The number of Site Management Servers (SMS), indexer nodes, locations and
endpoints is set in `deployment/deployment.yml`; `edrctl plan check` says when something does not fit and how
many SMS are needed. A 2,000-location, 40-SMS plan is part of the tests.

**Can the product be renamed?**
Yes: `branding:` in the deployment file sets the name, short code, logos and report texts
([branding.md](branding.md)). A few internal component names stay so that updates keep working.

## Installation

**Why one installer, but several services afterwards?**
The installer carries every component, so a technician runs one command. Afterwards the agent, the response
agent, Sysmon (Windows) and the anti-malware engine run as separate services because they are separate
products; the console manages them as one.

**What does a technician need to install an endpoint?**
The relay address and the enrollment password ([endpoint-installation-guide.md](endpoint-installation-guide.md)).
The relay tells the installer which location group the endpoint belongs to.

**Is there an MSI for group policy software installation?**
Not yet; the setup .exe works with group policy startup scripts, SCCM/MECM and Intune. An MSI wrapper can be
added ([gaps.md](gaps.md)).

**Does installing need a restart?** No.

## Network

**How much bandwidth does it use?**
Each location gets a fixed share of its link (25 % by default, at least 16 kbit/s). The planner chooses the
telemetry level and event rate that fit that share; [bandwidth.md](bandwidth.md) explains the figures, and
`docs/deployment-plan.md` shows the planned use for every location.

**What happens when a location's WAN link is down?**
Endpoints keep protecting themselves (anti-malware, local rules, firewall isolation stays in place) and buffer
their events locally (`docs/deployment-plan.md`, *Outage cover*: 30 hours to weeks depending on the
telemetry level). The relay refuses them while no SMS is reachable, so nothing is sent into the dead link;
when it returns the backlog is sent within the cap (*Catch-up*). Measured: [wan-measurements.md](wan-measurements.md).

**What happens when an SMS fails?**
Its relays switch to the standby SMS automatically; endpoints notice nothing. The planner checks that every
standby can carry the extra load.

**Do updates cross the WAN once per computer?**
No. Each bundle crosses each link once, inside its night-time transfer window, and computers update from their
location relay.

## Security

**How do we know an update has not been tampered with?**
Every bundle is signed with the organisation's offline key and every file's SHA-256 is listed in the signed
manifest. Global, every SMS and every relay check the signature and all hashes before publishing; a changed
bundle is rejected and recorded in a tamper-evident audit log. Vendor signatures are checked on the staging PC
and again on Windows endpoints.

**Is traffic between sites encrypted?**
Yes: relay-to-SMS traffic runs in a mutually authenticated TLS 1.3 tunnel, update transfers over SSH, and the
agent protocol itself is encrypted.

**What are the files named `!0000-edr-decoy` and `zzzz-edr-decoy`?** Ransomware bait placed by the
installer. Nothing legitimate changes them, so a change, deletion or rename isolates the computer at once
(alert 100310/100311). Opening one is harmless. See [the user manual](user-manual.md#ransomware-decoys).

**How do we know the detections work?** Every change runs 59 attack-technique cases and 16 everyday-admin
cases through a manager with the production rules; CI fails if a technique is missed or routine work
alerts. Results: [attack-coverage.md](attack-coverage.md); method: [detections.md](detections.md).

**Can analysts see only their region?**
Yes, with regional roles in the console ([security-hardening.md](security-hardening.md)).

## Operations

**Where are the logs?**
Endpoints: `C:\Program Files (x86)\ossec-agent\ossec.log` or `/var/ossec/logs/ossec.log`; Windows setup
`C:\ProgramData\Kavach EDR\setup.log`. Servers: `/var/ossec/logs/`; relays `journalctl -u haproxy -u nginx -u edr-sync`.

**How do I add a location?** Add a row to `deployment/locations.csv`, re-plan, run the relay playbook and
re-issue the enrollment certificates ([user-manual.md, 3.4](user-manual.md#34-growing-and-changing-the-estate)).

**How do I undo a bad update?** `edrctl repo rollback --channel prod` on Global; the tiers follow on their next sync.

## Glossary

| Term | Meaning |
|---|---|
| **Agent** | The endpoint program that collects events, watches files, checks configuration and carries out responses |
| **Response agent** | The endpoint program used for hunting and forensic collection (`<short>-responder`) |
| **Console** | The web interface on the Global node where analysts see alerts and act |
| **Hunting console** | The web interface of a region's hunting server, used for sweeps and forensics |
| **Global** | The central site: console, central manager, master update repository |
| **SMS** | Site Management Server: the regional server that analyses, responds and distributes updates for its locations |
| **Standby SMS** | The SMS a location's relay switches to when its own SMS fails |
| **Relay** | The small server at each location through which all EDR traffic and updates pass, capped to the location's share of the link |
| **Indexer** | The database that stores alerts centrally |
| **Bundle** | A signed package of updates (signatures, agent versions, configuration, installers) carried across the air gap |
| **Delta** | A bundle containing only what changed since the previous one |
| **Channel** | staging, test or prod: the stages a bundle passes before it reaches endpoints |
| **Cap** | The share of a location's WAN link that EDR traffic may use |
| **Telemetry level** | How much detail endpoints send: minimal, standard or full |
| **Location group** | The set of endpoints at one location; carries that location's policy |
| **Isolation** | Cutting an endpoint off the network except for its connection to the EDR, so it can still be investigated |
| **Quarantine** | Encrypting a malicious file into a protected store so it cannot run; it can be restored |
| **IOC** | Indicator of compromise: a known-bad file hash, address or domain |
| **Deployment file** | `deployment/deployment.yml`: the one place where the estate is configured |
| **Planner** | `edrctl plan`: checks the deployment file and generates the inventory, policies and sizing report |
