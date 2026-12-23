# Architecture

## Tiers

Every count below is set in `deployment/deployment.yml`; none is a limit of the design.

| Tier | Count | Runs | Purpose |
|---|---|---|---|
| Staging PC | 1, outside the air gap | `edrctl bundle build` | Downloads vendor content, checks vendor signatures, adds the purchaser's signature, writes full + delta archives to removable media. |
| Global | 1 + DR | Wazuh master + API, Wazuh dashboard, Global content repo, backups | Single console, policy source, cluster master, Global repository with staging/test/prod channels. |
| Indexer | 1, or 3 or more (Global) | Wazuh indexer (OpenSearch) | Central alert store (retention configurable), vulnerability states, snapshots to DR. |
| SMS | any number (one per region) | Wazuh worker, HAProxy mTLS tunnel endpoint, Velociraptor server + forwarder, SMS content repo, HTB shaper | Regional analysis, response, hunting, content distribution; works when its link to Global is down. |
| Relay | 1 per location | HAProxy (tunnel client), nginx cache, rsync pull, HTB shaper | Single egress of the location's EDR traffic; caches every update once; enforces the location cap. |
| Endpoint | any number | Wazuh agent, Sysmon (Windows), Velociraptor client, Defender (Windows) / ClamAV (Linux, FreeBSD), XProtect (macOS), Falco (container hosts) | Prevention, telemetry, detection, response. |

## Data flows

**Telemetry and alerts.** Agents send events to the relay on the LAN; the relay forwards them in a TLS 1.3,
mutually authenticated tunnel to their SMS (port 11514). The SMS's Wazuh worker decodes, correlates and raises
alerts, runs automatic response, and Filebeat ships the alerts compressed over TLS to the Global indexer. The
Wazuh payload is zlib-compressed and AES-encrypted end to end inside the tunnel.

**Hunting and forensics.** Velociraptor clients reach their regional server through the relay (port 18000 on the
SMS). Queries run on the endpoint; only matching rows travel. A forwarder writes each completed collection into a
JSON log that the co-located Wazuh worker turns into an alert, so hunt hits appear in the Global console.

**Content.** The Global repository imports signed bundles (removable media or diode), promotes them
staging -> test -> prod -> per region. Each SMS pulls its region's pointer from Global; each relay pulls from its
SMS inside the transfer window with a bandwidth limit. Every tier re-verifies the signature and every file hash
before publishing; tampered content is quarantined and audited. Endpoints fetch from the relay's nginx and check
each file against the signed manifest (and vendor Authenticode / GPG signatures).

**Policy.** `edrctl policy render` merges `policies/global.yml`, `regions/*.yml` and `groups/*.yml` (with locks) into
one Wazuh group per location/profile. The master holds the group configuration; the cluster replicates it to the
workers and agents fetch it on check-in.

## Ports

| From | To | Port | Protocol | Notes |
|---|---|---|---|---|
| Endpoint | Relay | 1514, 1515 | TCP | Wazuh events, enrollment (forwarded) |
| Endpoint | Relay | 8000 | TCP/TLS | Velociraptor (forwarded) |
| Endpoint | Relay | 8080 | HTTP | Content cache (verified files, signed manifest) |
| Relay | SMS | 11514, 11515, 18000 | TLS 1.2/1.3, mutual | Tunnel; client certificate required |
| Relay | SMS | 22 | SSH | `rrsync -ro` content pull |
| SMS | Global | 1516 | TCP (Wazuh cluster, AES) | Worker <-> master |
| SMS | Global | 22 | SSH | Content pull |
| SMS / Global | Indexer | 9200 | HTTPS | Filebeat, API |
| Admin | Global | 443 / 55000 | HTTPS | Dashboard / Wazuh API |
| Admin | SMS | 8889 | HTTPS | Velociraptor GUI (regional) |

## Sizing

Sizing follows from the deployment plan: `edrctl plan render ... --report docs/deployment-plan.md` lists the
vCPU, RAM and disk of every node, derived from the endpoint count, the telemetry level of each location, the
retention periods, the planned growth and the load each SMS carries when a neighbour fails. The plan of the
example deployment file is in [deployment-plan.md](deployment-plan.md); the hardware ratios can be changed
under `model:` in the deployment file.
The figures are planning estimates; confirm them with the PoC measurements (`bandwidth-steady-state.json` from the
e2e lab and the per-endpoint figures measured on the purchaser's endpoints).

Fixed minimums: Global 8 vCPU / 16 GB / 300 GB; relay 2 vCPU / 2 GB / 50 GB.

## Security model

* Internal PKI (`deploy/pki/edr-pki.sh`): indexer nodes, API, dashboard, Wazuh enrollment, relay client and SMS server
  certificates. Agents verify the manager certificate on enrollment (`server_ca_path`).
* The relay tunnel refuses clients without a PKI certificate and protocols below TLS 1.2 (tested).
* Downstream tiers pull with an SSH key restricted to `rrsync -ro` on the repository.
* Bundles: OpenPGP signature over a SHA-256 manifest; verification uses `gpgv` against a pinned keyring only.
* Audit: OpenSearch audit log, Wazuh API logs, and edrctl's hash-chained log of every import, promotion, sync and rejection.
