# Quick start

## 1. See it working (lab, about 30 minutes)

The lab runs a small but complete Kavach EDR on one Linux machine: an indexer, the Global manager, two
Site Management Servers behind encrypted tunnels, a regional hunting server, content repositories, a
location relay shaped to a slow WAN link, and two endpoints. It is built from the same configuration
templates as production and is what CI tests on every change.

Needs: a Linux machine with Docker (compose v2), 4 CPU cores, 16 GB RAM and 20 GB disk (the size of a CI runner); `python3` with
`pip install ./edrctl jinja2 pytest`; `gpg`, `ssh-keygen`, `openssl`; internet access to pull the images.

```sh
sudo sysctl -w vm.max_map_count=262144      # required by the indexer
KEEP=1 lab/run-e2e.sh                        # build, start, run the 34 end-to-end tests, keep it running
```

The run ends with a test summary; logs are in `lab/.artifacts/`. With `KEEP=1` the lab stays up: the manager
API is on `https://localhost:55000`, and `docker compose -f lab/docker-compose.yml ps` lists the containers.
Stop it with `docker compose -f lab/docker-compose.yml --profile agents down -v`.

The lab's size and links are described in `lab/deployment.yml`; try `edrctl plan check lab/deployment.yml`.

## 2. Production, in ten steps

Inside the air gap, on an admin host with a clone of this repository and Ansible:

1. **Describe the estate** in `deployment/deployment.yml` (Global, DR, indexers, as many SMS as needed,
   retention, branding) and the location register in `deployment/locations.csv` (name, relay, LAN, link).
2. **Check it**: `edrctl plan check deployment/deployment.yml`. Fix what it reports.
3. **Render it**:
   `edrctl plan render deployment/deployment.yml --inventory ansible/inventories/production --policies policies --report docs/deployment-plan.md --configs configs`.
   Order the servers listed in `docs/deployment-plan.md`.
4. **Secrets**: copy `ansible/inventories/production/group_vars/all/vault.example.yml` to `vault.yml`, fill it,
   `ansible-vault encrypt` it.
5. **Certificates**: `cd ansible && ansible-playbook playbooks/pki.yml`.
6. **First bundle**: on the internet-side staging PC, `staging/prepare.sh` and `edrctl bundle build` (see
   [offline-updates.md](offline-updates.md)); carry it across; import it on Global.
7. **Deploy**: `ansible-playbook playbooks/site.yml --ask-vault-pass` (indexers, Global, every SMS, relays, DR).
8. **Install endpoints**: from `http://<relay>:8080/agent/`, one file per platform, e.g.
   `KavachEDR-Setup.exe /S /RELAY=<relay> /PASSWORDFILE=<file>`
   ([endpoint-installation-guide.md](endpoint-installation-guide.md)).
9. **Check**: open the console at `https://<global>`; the endpoints appear under Agents, each in its location
   group; run the acceptance tests in [poc-atp.md](poc-atp.md).
10. **Run it**: the daily update and review routine in [operations.md](operations.md).

Details for every step: [deployment-runbook.md](deployment-runbook.md) and the [user manual](user-manual.md).
