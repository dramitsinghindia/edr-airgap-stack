# Deployment runbook

From empty VMs to enrolled endpoints. All steps run from an **offline admin host** inside the air gap that holds a
clone of this repository, Ansible, and the first full bundle.

## 0. Prerequisites

* VMs as listed in the plan report `docs/deployment-plan.md` (step 1 produces it): indexer nodes, Global, DR if
  planned, one VM per SMS (RHEL 9 or Ubuntu 24.04), one relay per location (any Linux host or 2 vCPU VM).
  Internal DNS optional; IPs work.
* An internal OS package mirror (Satellite / apt mirror) for base packages (chrony, haproxy, nginx, rsync, clamav).
* Internal NTP servers.
* Firewall openings per [architecture.md#ports](architecture.md#ports).
* The purchaser's bundle-signing public key (`.pki/edr-signing.gpg`), see [offline-updates.md](offline-updates.md).

## 1. Plan, inventory and secrets

1. Describe the estate in `deployment/deployment.yml` (addresses of Global, DR, indexers and every SMS; bandwidth
   defaults; retention) and the location register in `deployment/locations.csv` (name, relay, LAN, link speed,
   endpoints per location). See [user-manual.md, chapter 3](user-manual.md#3-configuring-the-deployment).
   Set the product name and artwork under `branding:` ([branding.md](branding.md)).
2. `edrctl plan check deployment/deployment.yml` until it reports `plan OK`.
3. `edrctl plan render deployment/deployment.yml --inventory ansible/inventories/production --policies policies --report docs/deployment-plan.md --configs configs`
   writes the inventory, one policy per location, the sizing report and the installers' branding file. Review `git diff`.
4. Hand-managed hosts (Linux endpoints deployed by Ansible) go in `ansible/inventories/production/endpoints.yml`.
5. `cp group_vars/all/vault.example.yml group_vars/all/vault.yml`, fill, `ansible-vault encrypt group_vars/all/vault.yml`.

## 2. PKI

```sh
cd ansible && ansible-playbook playbooks/pki.yml
```

Creates `.pki/` (root CA, indexer, admin, dashboard, every Wazuh node, every relay, SSH sync key) and, per SMS, an
enrollment certificate that names the relays it serves. Agents check that certificate against the relay address they
dial, so **after adding relays, delete `.pki/<sms>-enroll.pem` and re-run `pki.yml` and `sms.yml --tags wazuh_manager`**. Keep `.pki/` on
encrypted storage; it is never committed. To use the purchaser's CA, place its `root-ca.pem` / `root-ca-key.pem`
there first.

## 3. Seed the Global repository

Copy the first **full** bundle to the Global node and import it (step 3 of [offline-updates.md](offline-updates.md)),
promote it to `prod` and to every site. Until Global's nginx serves it, point `edr_pkg_base_url` at a temporary
HTTP server on the admin host that serves the bundle's `payload/` directory.

## 4. Deploy the tiers

```sh
ansible-playbook playbooks/site.yml --ask-vault-pass
```

Order: indexers -> Global (master, dashboard, repo) -> SMS one region at a time -> relays (10 at a time) -> DR.
Verify after each stage:

| Check | Command |
|---|---|
| Indexer cluster green | `curl --cacert .pki/root-ca.pem -u admin https://<idx>:9200/_cluster/health` |
| Cluster has 5 workers | `/var/ossec/bin/cluster_control -l` on the master |
| Tunnel requires client cert | `openssl s_client -connect <sms>:11514` without a cert must fail |
| Relay cap applied | `tc -s class show dev <wan>` on the relay |
| Content reached a relay | `edrctl repo status --root /srv/edr-repo` on the relay |

## 5. Endpoints

Every endpoint is installed from **one file** downloaded from its location relay,
`http://<relay>:8080/agent/` (built into every bundle; see [user-manual.md, section 6](user-manual.md#6-installing-and-managing-endpoints)).
Only the relay address and the enrollment password are needed.

**Windows** (GPO startup script, SCCM/MECM application, Intune, or by hand):

```bat
KavachEDR-Setup.exe /S /RELAY=10.101.1.5 /PASSWORDFILE=\\dc\edr$\authd.pass
```

Try `/WHATIF` first on a test machine. Recommended GPOs alongside: AppLocker/WDAC (application control), device
installation restrictions (allow by hardware ID), BitLocker To Go "deny write to unprotected drives", Windows
Firewall logging, local admin restriction (protects the agents from removal).

**Linux**: `sudo sh kavach-edr-agent-linux-x86_64.run --relay 10.101.1.5 --password-file authd.pass` (ARM64:
`-linux-aarch64.run`; container hosts add `--containers`), or `ansible-playbook playbooks/agents-linux.yml` with the
hosts in `endpoints.yml` (`agent_relay`).

**macOS**: deploy `kavach-edr-agent-macos.run` through MDM with a PPPC profile granting Full Disk Access to
`/Library/Ossec/bin/wazuh-agentd` and `/usr/local/sbin/kavach-responder`.

**FreeBSD**: `sh kavach-edr-agent-freebsd-amd64.run --relay ... --password-file ...` (the agent package itself comes
from the internal pkg mirror).

The scripts in `agents/` are what these files run; they can still be used on their own against a relay.

## 6. Acceptance

Run the ATP in [poc-atp.md](poc-atp.md). The same tests run automatically in `lab/`.

## Application control (spec 6.1, 6.2)

Use Windows Defender Application Control or AppLocker by GPO (publisher, hash, path rules; managed installer for
lockdown on servers) and `fapolicyd` on RHEL. Violations are collected by the Wazuh group config
(AppLocker channels at telemetry level standard/full).
