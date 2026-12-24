# Kavach EDR

*Air-gapped endpoint detection and response (repository: edr-airgap-stack). The product name and
artwork are configurable: see [docs/branding.md](docs/branding.md).*

An enterprise EDR platform for **air-gapped networks**, built from proven open-source engines and
the control plane they lack for this setting: signed offline updates, a regional hierarchy over
slow WAN links (tested down to a 32 kbit/s share), per-location relays and bandwidth caps.

Nothing about its size is fixed. The number of Site Management Servers (SMS), indexer nodes, locations
and endpoints, each location's link, cap and telemetry level, capacity per SMS, retention and the
traffic model are all set in one [deployment file](deployment/deployment.yml). The planner
(`edrctl plan`) checks the file, derives what is left out, leaves room for growth, reports what each
location and SMS can still take, and generates the Ansible inventory and policies from it. To grow,
add rows or SMS and re-plan.

Platforms: Windows, Windows Server, Linux, macOS, FreeBSD and container hosts.

```mermaid
flowchart LR
  subgraph Outside["Outside the air gap"]
    ST[Staging PC<br/>edrctl bundle build<br/>vendor sig checks + our signature]
  end
  subgraph Global["Global site"]
    IDX[(Wazuh indexer x3)]
    MST[Wazuh master + dashboard]
    GR[Global content repo<br/>staging -> test -> prod]
  end
  subgraph SMS["Site Management Servers (any number)"]
    WK[Wazuh worker]
    VR[Velociraptor server]
    TUN[mTLS tunnel endpoint]
    SR[SMS content repo]
  end
  subgraph LOC["Locations (any number)"]
    RL[Relay<br/>tunnel + cache + HTB cap]
    EP[Endpoints<br/>Wazuh, Sysmon, Velociraptor,<br/>Defender / ClamAV, Falco]
  end
  ST -- "USB / data diode<br/>signed .tar.xz" --> GR
  GR -- "rsync/SSH, delta, verified" --> SR
  SR -- "rsync/SSH in window, capped" --> RL
  EP -- LAN --> RL
  RL -- "TLS 1.3 mutual auth,<br/>16-256 kbps cap" --> TUN
  TUN --> WK & VR
  WK -- "alerts, TLS, compressed" --> IDX
  MST <-- cluster --> WK
```

## What is in the box

| Path | What it is |
|---|---|
| [`edrctl/`](edrctl/) | Python control plane ([command reference](docs/edrctl-reference.md)): deployment planning, signed bundles and deltas, staged channels and rollback, tiered bandwidth-capped sync with re-verification, policy inheritance with locks, IOC import (STIX/OpenIOC/CSV), shaper generator, hash-chained audit log, fleet reports. 98 tests. |
| [`configs/`](configs/) | Production configuration: Wazuh manager/agent/indexer templates, MITRE-mapped rules, active-response scripts (isolate/release, kill, encrypted quarantine) for Linux, FreeBSD, macOS and Windows, HAProxy mTLS tunnel, relay cache, ClamAV, Sysmon, auditd, Falco, Velociraptor artifacts, systemd units. |
| [`deployment/`](deployment/) | The deployment description: Global, DR, indexers, any number of SMS, bandwidth defaults, retention, and the location register (CSV). `edrctl plan` checks it and generates the inventory, location policies and [sizing report](docs/deployment-plan.md). |
| [`ansible/`](ansible/) | Deployment of every tier from an offline admin host: PKI, indexer cluster, Global, DR, every SMS, relays, Linux endpoints, offline update import. ansible-lint production profile. |
| [`agents/`](agents/) + [`tools/build_agent_packages.py`](tools/build_agent_packages.py) | **One installer file per platform** (Windows setup .exe; self-extracting .run for Linux, macOS, FreeBSD) carrying every endpoint component, built into each signed bundle and served by every relay. Needs only the relay address and enrollment password. |
| [`staging/`](staging/) | What an offline bundle contains (`sources.yml`) and how it is assembled on the internet-side staging PC. |
| [`deploy/pki/`](deploy/pki/) | Internal CA and certificates (openssl only). |
| [`lab/`](lab/) | End-to-end lab: indexer, master, 2 SMS behind mTLS tunnels, regional Velociraptor, content repos, a shaped relay and 2 endpoints on an isolated LAN - built from the same templates as production. |
| [`docs/`](docs/) | Architecture, decisions, compliance matrix (every spec clause), runbooks, PoC/ATP plan, gaps. |

## Tested

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push:

* **lint** - ruff, shellcheck, xmllint, yamllint, ansible-lint (production), HAProxy config check;
* **unit** - edrctl on Python 3.10 and 3.13 with real GnuPG and rsync between tiers, plus kernel-level
  tests as root: isolation with nftables in network namespaces, HTB shapers applied with `tc`;
* **windows** - PSScriptAnalyzer, real encrypted quarantine/restore, installer dry run;
* **e2e** - the full lab: cluster formation, mTLS enforcement, enrolment through the relay, group policy,
  detections reaching the Global index, custom rules via logtest, isolation over a 32 kbit/s link,
  Velociraptor IOC sweep forwarded as a Wazuh alert, the signed update chain with tamper rejection,
  measured steady-state WAN use, fleet reporting and SMS failover;
* **staging-sources** - every vendor download URL in the bundle definition resolves.

## Start here

1. [docs/user-manual.md](docs/user-manual.md): configuring, deploying, operating, responding, updating, troubleshooting.
2. [docs/architecture.md](docs/architecture.md): how the tiers fit, data flows, ports.
3. [deployment/deployment.yml](deployment/deployment.yml) and [docs/deployment-plan.md](docs/deployment-plan.md): the configuration and what it plans.
4. [docs/compliance-matrix.md](docs/compliance-matrix.md): each specification clause, Met / Partial / Gap, how, evidence.
5. [docs/deployment-runbook.md](docs/deployment-runbook.md): from bare VMs to enrolled endpoints.
6. [docs/offline-updates.md](docs/offline-updates.md): the daily update procedure.
7. [docs/edrctl-reference.md](docs/edrctl-reference.md): every `edrctl` command.
8. [docs/decisions.md](docs/decisions.md) and [docs/gaps.md](docs/gaps.md): why each choice was made; what the stack does not do.

## Versions

Pinned in [VERSIONS.yml](VERSIONS.yml): Wazuh 4.14.12, Velociraptor 0.77.4, ClamAV 1.4.7 (LTS),
Falco 0.45.2, Sysmon 15.3.

## Licence

Components, versions and licences: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

This repository: MIT. Bundled third-party software keeps its own licence (Wazuh GPLv2, Velociraptor
AGPLv3, ClamAV GPLv2, Falco Apache-2.0, Sysmon Sysinternals licence, Microsoft Defender part of Windows).
