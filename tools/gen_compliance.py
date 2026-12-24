#!/usr/bin/env python3
"""Generate docs/compliance-matrix.md and .csv: every specification clause, how this stack meets it,
and the evidence (test or file). Statuses are deliberately conservative.

  Met      - fully met by this stack as built and tested
  Partial  - met in part; the gap and the mitigation are stated
  Gap      - not met by this open-source stack; options are stated
  N/A      - commercial / procurement clause, not a property of the software
"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLAUSES = {c[0]: c[1] for c in json.loads((ROOT / "docs/spec-clauses.json").read_text())}
CLAUSES.update({
    "4.15": "Feature matrix per OS version; support below the Table 4A minimum is non-compliant.",
    "4.16": "All operating systems managed from the same console, policies, alerts and licence pool.",
    "4.17": "Linux agents need no kernel module recompilation or reboot after kernel updates.",
    "4.18": "New major OS versions supported within 90 days of general availability.",
    "4.19": "End-of-support OS versions keep receiving content updates for the contract term.",
    "4.20": "Agents support x86-64 and ARM64 where the OS runs on both.",
    "4.21": "Container hosts mandatory: Docker/Kubernetes hosts, DaemonSet from offline registry, container metadata, stop/kill container.",
    "4A.1": "Windows desktop: Windows 11, Windows 10 22H2 / LTSC 2019, 2021; x64 and ARM64 - Full.",
    "4A.2": "Windows Server 2016, 2019, 2022, 2025 incl. Server Core, DCs, Hyper-V hosts - Full.",
    "4A.3": "Legacy Windows 7 SP1, 8.1, Server 2008 R2, 2012, 2012 R2 - Core plus device and application control.",
    "4A.4": "Linux Red Hat family: RHEL 8-10, Rocky, Alma, Oracle 8-9 - Core plus firewall and USB control.",
    "4A.5": "Linux Debian family: Ubuntu LTS 20.04-24.04, Debian 11-13, BOSS GNU/Linux - Core plus firewall and USB control.",
    "4A.6": "Linux SUSE: SLES 12 SP5 and 15, openSUSE Leap 15 - Core plus firewall and USB control.",
    "4A.7": "Legacy Linux: RHEL/CentOS 6-7, Oracle 7, Ubuntu 16.04/18.04, Debian 9/10, SLES 11 - Core.",
    "4A.8": "macOS 14, 15, 26 (current and two previous), Intel and Apple silicon - Core plus device control, firewall, DLP.",
    "4A.9": "FreeBSD 13.x, 14.x and later - Core.",
    "4A.10": "Other Unix (optional): AIX, Solaris, HP-UX - Core where available.",
    "4A.11": "Container hosts: Docker and Kubernetes hosts and nodes - Core plus container-aware visibility and response.",
})

M, P, G, NA = "Met", "Partial", "Gap", "N/A"
E2E = "lab/tests/"
# clause: (status, how it is met / what is missing, evidence)
DATA = {
 "2.1": (M, "Wazuh master on the Global node; one Wazuh worker per SMS (5 in the reference plan, any number configurable); every location is assigned a parent and a standby SMS by the deployment plan.", "deployment/deployment.yml; edrctl/tests/test_plan.py; " + E2E + "test_01_platform.py::test_cluster_has_master_and_both_sms_workers"),
 "2.2": (M, "Each SMS runs the Wazuh worker (analysis, alerting, active response), a regional Velociraptor server, the content repository and its own logs.", E2E + "test_02, test_03, test_05"),
 "2.3": (P, "A relay per location caches each update once (edrctl sync + nginx) and carries all EDR traffic through one mTLS tunnel. The relay must be a Linux host (existing Linux server, small VM or fanless box), not any Windows endpoint.", E2E + "test_06_updates.py"),
 "2.4": (P, "Agents list relay -> standby relay -> SMS; HAProxy fails over between SMS automatically. A standby relay needs its own sync timer; promotion of a Windows endpoint to relay is not automatic.", "configs/wazuh/agent/ossec.conf.j2; configs/haproxy/relay.cfg.j2"),
 "2.5": (M, "One installer file per platform carries every component and is served by the location relay; only per-location settings are read from the relay, nothing crosses the WAN per endpoint.", "tools/build_agent_packages.py; agents/"),
 "2.6": (P, "Wazuh dashboard on the central indexer gives one view of agents, alerts, inventory and vulnerabilities for all regions. Velociraptor stays per region (one console per SMS); its hunt results are forwarded into the Global alerts.", E2E + "test_03 (Global index), test_05 (forwarding)"),
 "2.7": (M, "edrctl policy: global -> region -> group with locked keys, rendered to Wazuh group configs; overrides of locked keys are refused.", "edrctl/tests/test_policy_bandwidth.py; " + E2E + "test_02::test_group_policy_applied"),
 "2.8": (P, 'Defender/ClamAV/Sysmon/Velociraptor/decoys keep protecting offline and FIM/inventory state resyncs on reconnect, but measured in the lab about half the events of a 15-minute outage were lost (the Wazuh agent drops events while disconnected); see docs/gaps.md.', E2E + "test_10_wan.py; docs/wan-measurements.md"),
 "2.9": (P, "Indexer: 3-node cluster plus nightly snapshots to the DR repository (RPO 24 h). Wazuh master: cold standby rebuilt from nightly config backup (documented RTO about 4 h). No automatic master failover.", "ansible/roles/backup, roles/wazuh_indexer; docs/operations.md"),
 "2.10": (M, "If an SMS tunnel or SMS fails, relays move agents to the standby SMS automatically; agents keep protecting meanwhile.", E2E + "test_09_failover.py"),
 "2.11": (M, "Locations, endpoints and SMS are rows in the deployment plan; edrctl plan checks that every SMS can absorb a failed neighbour's locations and sizes the nodes (docs/deployment-plan.md); 1,500 endpoints / 100 locations need only new rows.", "docs/architecture.md#sizing"),
 "2.12": (M, "chrony with internal NTP servers only on every server; Wazuh and Velociraptor log ISO-8601 timestamps with zone.", "ansible/roles/common"),
 "2.13": (M, "Plain RHEL/Ubuntu VMs on VMware, Hyper-V or KVM; per-node sizing generated from the deployment plan.", "docs/deployment-plan.md"),
 "2.14": (M, 'HTB cap per location on the relay uplink (and per relay on the SMS); measured in the lab at a 32 kbit/s cap: quiet operation, a 1,000-event burst and a 600 ms / 1 % loss link stay inside the cap.', E2E + "test_07_bandwidth.py, test_10_wan.py; docs/wan-measurements.md"),
 "2.15": (M, 'Measured per endpoint and direction in the lab, plus bytes per event on the wire (205 for small events; the planner uses 250); planning figures from `edrctl plan` / `edrctl bandwidth budget`.', E2E + "test_07_bandwidth.py, test_10_wan.py"),
 "2.16": (M, "Caps per location (relay and SMS shapers), transfer windows and bandwidth limits per tier, set per location in the deployment plan or derived from the link speed (edrctl plan).", "edrctl/tests/test_repo_distribute.py::test_transfer_window_and_bwlimit"),
 "2.17": (P, "HTB gives Wazuh and Velociraptor control traffic priority over bulk sync. Alerts and telemetry share the Wazuh channel, so they cannot be prioritised separately on the wire; the agent EPS cap bounds telemetry.", "edrctl/src/edrctl/bandwidth.py"),
 "2.18": (M, "Delta archives for removable media; between tiers rsync sends only changed blocks (--link-dest, --fuzzy); ClamAV CDIFFs. Agent upgrades are full packages, but cross each WAN link once.", "edrctl/tests/test_bundle.py::test_delta_*; " + E2E + "test_06::test_unchanged_files_not_resent"),
 "2.19": (P, "Telemetry level per group (event filters, EPS, inventory intervals). FIM and inventory send deltas only. There is no general event de-duplication/aggregation on the agent.", "edrctl/src/edrctl/policy.py"),
 "2.20": (P, "Prevention (Defender, ASR, CFA, ClamAV) and hunts/sweeps (Velociraptor) run on the endpoint and return results only. Wazuh rule correlation runs on the SMS, so those alerts follow event upload.", E2E + "test_05_velociraptor.py"),
 "2.21": (M, "notify_time / time-reconnect per agent (60 s / 300 s default here); keep-alive size measured in the lab.", "configs/wazuh/agent/ossec.conf.j2"),
 "2.22": (M, "rsync --partial-dir resumes; every bundle is re-verified on arrival; Wazuh and Velociraptor reconnect and resend.", "edrctl/src/edrctl/distribute.py; edrctl tests"),
 "2.23": (M, "Isolation/release, kill and quarantine verified over the shaped 32 kbit/s link; Velociraptor collections are throttled with ops/sec and upload limits.", E2E + "test_04_response.py"),
 "2.24": (P, "Per-location byte counters (tc -s) and sync status/backlog (edrctl repo status) exist on relays and SMS; no ready-made dashboard panel or threshold alert yet.", "docs/operations.md#wan-monitoring"),
 "2.25": (M, "Wazuh agent messages are zlib-compressed; Velociraptor compresses its messages; rsync -z; Filebeat compression_level 6.", "configs/; ansible/roles/wazuh_manager/templates/filebeat.yml.j2"),
 "2.26": (P, "TLS 1.2/1.3 with AES-256-GCM on relay->SMS (HAProxy, tested), SSH AES-256-GCM for sync, TLS for Filebeat/indexer/API. Two hops use the products' own AES framing instead of TLS: agent->relay on the LAN (Wazuh) and master<->worker (Wazuh cluster).", E2E + "test_01_platform.py::test_tunnel_*"),
 "2.27": (P, "Mutual TLS with internal-PKI certificates between relays and SMS (tested), PKI certificates for indexer, API, dashboard and enrollment; SSH keys for sync. Wazuh agents authenticate with per-agent keys, not certificates.", E2E + "test_01::test_tunnel_rejects_client_without_certificate"),
 "2.28": (P, "Bundles are signed with the purchaser's offline key on the staging machine after vendor signatures are checked; every tier verifies before publishing (tampering rejected and audited). Not OEM-signed; endpoints verify hashes against the signed manifest plus vendor signatures.", E2E + "test_06::test_full_chain_and_relay_rejects_tampering"),
 "2.29": (P, "Run servers on RHEL 9 in FIPS mode for validated OpenSSL/OpenSSH; Velociraptor (Go) and Wazuh crypto are not FIPS-validated modules.", "docs/security-hardening.md"),
 "3.1": (M, "Every component works fully offline; nothing requires internet or cloud.", "docs/architecture.md"),
 "3.2": (P, "Signatures, behaviour rules and exploit protection run locally. Defender's on-device ML models work offline; cloud-delivered protection is off. There is no ML engine on Linux/macOS/FreeBSD.", "agents/windows/Install-EDRAgent.ps1"),
 "3.3": (M, "staging/sources.yml + edrctl bundle build fetch signatures, CTI snapshot, IOC lists, rules, agent versions for all platforms.", "staging/sources.yml"),
 "3.4": (M, "OpenPGP detached signature over a SHA-256 manifest; unsigned, altered or extra files are rejected and audited.", "edrctl/tests/test_bundle.py; test_repo_distribute.py::test_rejected_import_is_audited"),
 "3.5": (M, "Single .tar.xz archive per bundle on removable media or across a one-way diode; staging runs outside the air gap.", "docs/offline-updates.md"),
 "3.6": (M, "Full and delta archives; sizes reported at build time ('n of m files changed'); typical sizes to be recorded in the PoC.", "edrctl bundle build --base-manifest"),
 "3.7": (P, "Vendors publish daily or more often (Defender, ClamAV, Wazuh CTI); bundle frequency is the purchaser's staging schedule (daily recommended).", "docs/offline-updates.md"),
 "3.8": (M, "staging -> test -> prod -> per-site channels with enforced order and rollback.", "edrctl/tests/test_repo_distribute.py::test_import_promote_rollback"),
 "3.9": (P, "Upgrades by re-running the installer from the relay (GPO/SCCM/Ansible, schedulable) or Wazuh WPK upgrade from the console (crosses the WAN per agent).", "docs/operations.md#agent-upgrades"),
 "3.10": (P, "Wazuh shows agent version and last keep-alive; edrctl report fleet lists outdated/stale agents. AV signature version per endpoint is not centrally listed (available per host via Velociraptor).", E2E + "test_08_reports.py"),
 "3.11": (M, "Open-source components: no licence activation, nothing expires.", "-"),
 "3.12": (M, "Defender MAPS and sample submission off; Wazuh CTI offline-url; ClamAV private mirror; Falco artifact following off; no telemetry to vendors.", "agents/windows/Install-EDRAgent.ps1; configs/"),
 "3.13": (M, "edrctl ioc import: STIX 2.x, OpenIOC 1.x, CSV, YARA -> Wazuh CDB lists + Velociraptor sweep CSV.", "edrctl/tests/test_ioc.py"),
 "3.14": (NA, "No sandbox is offered.", "-"),
 "3.15": (M, "Documented offline download, transfer, verification, import and upgrade procedure.", "docs/offline-updates.md"),
 "4.1": (P, "One installer file per platform deploys and configures every component in one step (relay address and password only); the components still run as separate services (agent, response agent, Sysmon, Defender/ClamAV, Falco); modules are switched by policy without reinstalling.", "tools/build_agent_packages.py; docs/user-manual.md#6-installing-and-managing-endpoints"),
 "4.2": (P, "Windows 10/11, Server 2016-2025, RHEL/Ubuntu/Debian/SUSE, macOS and FreeBSD covered (see Table 4A rows); legacy Windows limited.", "agents/"),
 "4.3": (P, "Agents run on VMs and VDI; non-persistent desktops need agent names tied to the VM and Defender's VDI settings; no dedicated scan offload.", "docs/deployment-runbook.md"),
 "4.4": (P, "Resource use to be measured in the PoC; lab records CPU/memory of the agent containers.", "docs/poc-atp.md"),
 "4.5": (P, "Agent stop/removal is alerted (rule 100600); auditd watches agent files on Linux; service ACLs via GPO. Defender Tamper Protection needs Microsoft cloud management and is not available offline.", "configs/wazuh/rules; configs/auditd/edr.rules"),
 "4.6": (G, "No per-device uninstall password in Wazuh or Velociraptor. Mitigation: local admin restrictions via GPO; uninstall raises a disconnection/tamper alert.", "-"),
 "4.7": (P, "Single setup .exe with silent switches for GPO startup scripts, SCCM/MECM and Intune; self-extracting .run for Linux, macOS (via MDM) and FreeBSD; Ansible push for Linux; golden image. No MSI wrapper yet (needed only for GPO software installation).", "tools/build_agent_packages.py; ansible/roles/agent_linux"),
 "4.8": (M, "edrctl report unmanaged compares an AD/CMDB/scan export with enrolled agents.", "edrctl/tests/test_wazuh_cli.py::test_unmanaged"),
 "4.9": (M, "No reboot for Wazuh, Velociraptor, Sysmon or Falco installs/upgrades; Defender platform updates can occasionally need one.", "-"),
 "4.10": (M, "Agent -> relay (LAN) -> mutual-TLS tunnel -> SMS; payloads compressed.", E2E + "test_02_agents.py"),
 "4.11": (P, 'Protection continues offline; event history of an outage is partly lost (measured, docs/wan-measurements.md); Velociraptor buffers on disk.', "docs/wan-measurements.md; docs/gaps.md"),
 "4.12": (M, "Disconnected agents flagged by Wazuh; edrctl report fleet --stale-days; removal via Wazuh API (older_than).", "edrctl/src/edrctl/wazuh.py"),
 "4.13": (P, "Windows: Defender real-time, on-demand, scheduled. Linux: ClamAV on-access (clamonacc) for configured paths, on-demand and scheduled. macOS XProtect; FreeBSD on-demand/scheduled only.", "configs/clamav/clamd.conf.j2"),
 "4.14": (P, "Defender exclusions by path, extension, process and CPU load factor; ClamAV path exclusions and nice. Hash/certificate exclusions are not available in these engines (use Wazuh rule exceptions).", "-"),
 "4.15": (M, "Per-OS feature matrix provided (this document, Table 4A rows).", "docs/compliance-matrix.md"),
 "4.16": (M, "One Wazuh console and policy set for every OS.", "-"),
 "4.17": (M, "No kernel modules: Wazuh uses auditd/eBPF whodata, Falco modern eBPF, Velociraptor userspace.", "-"),
 "4.18": (P, "Depends on upstream projects' release cadence; not contractually guaranteed.", "-"),
 "4.19": (P, "Content keeps flowing to legacy OS where the agent version still supports them; upstream support for very old OS ends.", "-"),
 "4.20": (P, "x86-64 everywhere; ARM64 for Windows (Defender/Sysmon), Linux and macOS agents; Velociraptor ARM64 static builds may lag.", "staging/sources.yml"),
 "4.21": (M, "Container hosts: node agents + Falco with container/pod metadata; DaemonSet from an offline registry; stop/kill via Velociraptor/AR.", "agents/kubernetes/"),
 "5.1": (M, "Defender (Windows) and ClamAV (Linux/FreeBSD/optional macOS) signature engines plus Wazuh rootcheck.", "-"),
 "5.2": (P, "Defender's local ML models (offline). No pre-execution ML on non-Windows platforms.", "-"),
 "5.3": (M, 'Sysmon, Windows Security and Linux audit telemetry with Wazuh rules plus EDR ATT&CK rules (100301-100403, 101000-101117) for scripts, WMI, LOLBins, injection, credential dumping, persistence and tampering; 59 technique cases and 16 benign cases replayed through the production ruleset on every change. Defender AMSI/behaviour monitoring.', "lab/run-detections.sh (CI job detections); docs/attack-coverage.md"),
 "5.4": (P, 'Ransomware decoy files watched in real time (any change isolates the endpoint, rules 100310/100311, lab test_12), controlled folder access, FIM burst and shadow-copy/recovery deletion rules auto-isolate. No automatic file restore/rollback.', E2E + "test_12_decoys.py; rules 100105, 100300, 100301, 100310"),
 "5.5": (P, "Windows: Defender exploit protection and ASR rules. Linux/macOS rely on OS hardening only.", "agents/windows/Install-EDRAgent.ps1"),
 "5.6": (P, "CVE inventory per endpoint (Wazuh vulnerability detection, offline). No virtual patching / host IPS deep packet inspection.", "-"),
 "5.7": (P, "Detection of C2 by IOC lists on Sysmon network/DNS events; blocking via active response (firewall) on match. No URL reputation filtering.", "rules 100201, 100202"),
 "5.8": (M, "ClamAV MaxRecursion/archives/packers; Defender archive scanning.", "configs/clamav/clamd.conf.j2"),
 "5.9": (M, "Defender removable-drive scanning; ClamAV on-access includes /media, /run/media, /mnt.", "-"),
 "5.10": (P, "Defender remediates its detections; edr-response quarantines/kills; persistence clean-up through Velociraptor remediation artifacts (analyst-driven).", "-"),
 "5.11": (M, "AES-256 encrypted quarantine (DPAPI-protected key on Windows), restore, retention purge.", "tests/test_active_response.py; CI windows job"),
 "5.12": (P, 'Windows: brute force, PsExec-style services, WMI and WinRM remote execution, LSASS/SAM/NTDS credential theft, SSH tunnels (rules 100400-100403, 101004, 101040-101043, 101060, 101070). Linux: SSH brute force, reverse shells. No network-level lateral-movement sensor.', "docs/attack-coverage.md"),
 "5.13": (P, "Isolation and port blocking by active response; share restriction and write-deny via Velociraptor/GPO scripts (manual).", "-"),
 "5.14": (M, "Wazuh rule exceptions (level 0 overrides) per group or global; CDB allowlists; Defender/ClamAV exclusions.", "-"),
 "6.1": (P, "Windows AppLocker/WDAC (hash, path, publisher) via GPO; RHEL fapolicyd. No regex/reputation rules; not managed from the EDR console.", "docs/deployment-runbook.md#application-control"),
 "6.2": (P, "WDAC with managed installer / fapolicyd trust for lockdown of servers.", "-"),
 "6.3": (P, "Installed software per endpoint (Wazuh inventory); no category grouping.", "-"),
 "6.4": (P, "Windows Firewall via GPO and nftables/firewalld via Ansible, with logging; not managed from the EDR console.", "-"),
 "6.5": (P, "Windows device installation and removable storage policies (USB, CD/DVD, WPD) via GPO; USB write-block switch in the installer; Linux USBGuard optional.", "agents/windows/Install-EDRAgent.ps1"),
 "6.6": (P, "Allow by hardware/instance ID through GPO device installation restrictions.", "-"),
 "6.7": (G, "No temporary/offline device-access approval codes.", "-"),
 "6.8": (P, "PnP event 6416 and Sysmon file-create events; file hashes for copies to removable media are not complete.", "rule 100500"),
 "6.9": (P, "BitLocker To Go: GPO 'deny write access to drives not protected by BitLocker'.", "docs/deployment-runbook.md"),
 "6.10": (G, "No DLP in this open-source stack.", "Options: docs/gaps.md"),
 "6.11": (G, "No DLP content inspection.", "docs/gaps.md"),
 "6.12": (G, "No DLP channel coverage.", "docs/gaps.md"),
 "6.13": (G, "No DLP actions.", "docs/gaps.md"),
 "7.1": (M, "Sysmon (process, file, registry, network, DNS, image load), Security/PowerShell logs; Linux auditd; macOS unified log; FreeBSD auth logs.", "configs/sysmon; configs/auditd"),
 "7.2": (P, "Alerts kept 400 days in the indexer. Raw telemetry is archived on each SMS only when wazuh_archives is enabled; storage for 90/180 days must be sized accordingly.", "ansible group_vars (telemetry_retention_days)"),
 "7.3": (M, 'Every EDR rule carries MITRE ATT&CK IDs; wrong mappings of built-in rules corrected (101032, 101036, 101090, 101091); coverage per technique generated on every change, with an ATT&CK Navigator layer; dashboard MITRE view.', "docs/attack-coverage.md; docs/attack-navigator-layer.json"),
 "7.4": (P, "Frequency/correlation rules and per-agent grouping; process tree and timeline on demand in Velociraptor. No automatic incident object.", "-"),
 "7.5": (G, "No offline file-reputation database.", "-"),
 "7.6": (M, "Velociraptor VQL (saved and scheduled hunts) over live endpoints; dashboard/DQL search over alerts and archives.", E2E + "test_05_velociraptor.py"),
 "7.7": (M, "IOC feeds (STIX/OpenIOC/CSV) to lists and sweeps; YARA on disk and memory via Velociraptor; history searched in the indexer.", "edrctl/tests/test_ioc.py; " + E2E + "test_05"),
 "7.8": (M, "Live sweeps of files, processes, registry and services (Velociraptor).", E2E + "test_05_velociraptor.py"),
 "7.9": (M, "Custom Wazuh rules; Sigma rules run in Velociraptor.", "configs/wazuh/rules"),
 "7.10": (P, "Kill, quarantine, isolate/release, remote shell, scripts, file/memory collection. Blocking a hash fleet-wide via CDB list + auto-quarantine. No malware change rollback.", E2E + "test_04_response.py"),
 "7.11": (M, "Velociraptor hunts and Wazuh active response to many agents across regions.", "-"),
 "7.12": (M, "Built-in playbooks: rule groups edr_auto_isolate / edr_auto_quarantine trigger response without a SOAR.", "configs/wazuh/manager/ossec.conf.j2"),
 "7.13": (G, "No case management (status, assignee, verdict) built in. Option: integrate an open-source case tool (e.g. DFIR-IRIS) on-premise.", "docs/gaps.md"),
 "7.14": (M, "Collections stay on the regional SMS filestore.", "-"),
 "8.1": (M, "Web consoles over HTTPS (Wazuh dashboard, Velociraptor GUI).", "-"),
 "8.2": (P, "Wazuh RBAC by agent group and OpenSearch document-level security per region can be configured; not pre-built.", "docs/security-hardening.md"),
 "8.3": (P, "LDAP/AD and SAML (on-prem IdP, which can enforce MFA) through OpenSearch security; no native MFA.", "-"),
 "8.4": (P, "OpenSearch audit log and Wazuh API logs; edrctl's own log is hash-chained (tamper-evident) and exportable to CSV.", "edrctl/tests/test_repo_distribute.py::test_audit_tamper_detected"),
 "8.5": (P, "Groups by site/region with hierarchical inheritance (edrctl policy). No dynamic or time-based groups.", "-"),
 "8.6": (P, "Dashboards for agents, alerts by severity, vulnerabilities and MITRE ATT&CK; unmanaged endpoints via edrctl report.", "-"),
 "8.7": (M, "OpenSearch Dashboards reporting (PDF/CSV), on demand and scheduled; internal SMTP.", "-"),
 "8.8": (P, "Email (Wazuh) and syslog over TLS (rsyslog); no SNMP traps.", "ansible/roles/siem_forward"),
 "8.9": (M, "Syslog/TLS JSON to the SIEM; Wazuh and OpenSearch REST APIs.", "-"),
 "8.10": (M, "ISM policy keeps alerts 400 days.", "ansible/roles/wazuh_indexer/templates/ism-policy.json.j2"),
 "8.11": (M, "Wazuh vulnerability detection from the offline CTI snapshot.", "configs/wazuh/manager/ossec.conf.j2"),
 "8.12": (M, "Nightly config archives and indexer snapshots; restore procedure documented.", "ansible/roles/backup; docs/operations.md"),
 "8.13": (P, "Internal PKI supported throughout. Encryption at rest relies on OS disk encryption (LUKS) on servers.", "docs/security-hardening.md"),
 "8.14": (M, "Server packages arrive in signed bundles and the purchaser's OS mirror.", "staging/sources.yml"),
 "4A.1": (M, "Wazuh, Sysmon, Velociraptor, Defender with ASR/CFA; ARM64 for Defender/Sysmon/Wazuh.", "agents/windows"),
 "4A.2": (M, "Same stack on Windows Server.", "agents/windows"),
 "4A.3": (P, "Wazuh agent supports these versions; current Velociraptor builds do not support Windows 7; Defender coverage on 2012 R2 is limited.", "-"),
 "4A.4": (M, "Wazuh, Velociraptor (static), ClamAV, auditd, nftables isolation.", "agents/linux; tests/test_active_response.py"),
 "4A.5": (M, "As 4A.4; Ubuntu agent exercised in the lab.", E2E),
 "4A.6": (M, "As 4A.4 (zypper path in the installer).", "agents/linux"),
 "4A.7": (P, "Wazuh and static Velociraptor run; ClamAV packages may be old on these distributions.", "-"),
 "4A.8": (P, "Wazuh, Velociraptor, XProtect, pf isolation. No DLP; device control via MDM profiles.", "agents/macos"),
 "4A.9": (P, "Wazuh (FreeBSD port), Velociraptor freebsd-amd64, ClamAV on-demand/scheduled, pf isolation.", "agents/freebsd"),
 "4A.10": (P, "Wazuh agents exist for AIX/Solaris/HP-UX; no Velociraptor client.", "-"),
 "4A.11": (M, "Falco + node agents with container metadata.", "agents/kubernetes"),
}
for c in [k for k in CLAUSES if k.startswith("9.")]:
    DATA.setdefault(c, (NA, "Commercial/procurement clause (hardware, licences, support, eligibility, PoC) - not a software property. The lab (lab/) covers the PoC test list in clause 9.14.", "docs/poc-atp.md" if c == "9.14" else "-"))


def key(c):
    a, b = c.split(".")
    return (int(a) if a.isdigit() else 4.5, int(b))


def main():
    rows = [(c, CLAUSES.get(c, ""), *DATA[c]) for c in sorted(DATA, key=key)]
    missing = [c for c in CLAUSES if c not in DATA]
    assert not missing, f"clauses without an entry: {missing}"
    counts = {s: sum(1 for r in rows if r[2] == s) for s in (M, P, G, NA)}
    with open(ROOT / "docs/compliance-matrix.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Clause", "Requirement", "Status", "How it is met / what is missing", "Evidence"])
        w.writerows(rows)
    md = ["# Specification compliance matrix", "",
          "Generated by `tools/gen_compliance.py` from the EDR technical specification. Status is conservative:",
          "**Met** = fully met and tested or configured; **Partial** = met in part, gap stated; **Gap** = not met by this",
          "open-source stack; **N/A** = commercial clause.", "",
          f"**Summary:** {counts[M]} Met, {counts[P]} Partial, {counts[G]} Gap, {counts[NA]} N/A "
          f"(of {len(rows)} clauses). Gaps and options: [gaps.md](gaps.md).", "",
          "| Clause | Requirement | Status | How it is met / what is missing | Evidence |",
          "|---|---|---|---|---|"]
    for c, req, st, how, ev in rows:
        req = req.replace("|", "/")
        md.append(f"| {c} | {req} | **{st}** | {how.replace('|', '/')} | {ev.replace('|', '/')} |")
    (ROOT / "docs/compliance-matrix.md").write_text("\n".join(md) + "\n")
    print(counts)


if __name__ == "__main__":
    main()
