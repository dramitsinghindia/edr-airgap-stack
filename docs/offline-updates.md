# Offline updates (daily procedure)

Signed bundles carry everything the network needs: Wazuh packages and the CTI vulnerability snapshot, Defender
security intelligence, ClamAV databases (with CDIFF deltas), Velociraptor builds, Sysmon, Falco, this repository's
configs and the IOC lists. Specification clauses 3.3-3.8, 2.18, 2.28.

## 1. Staging PC (outside the air gap)

One-time: create the signing key **offline** (on an encrypted, removable-media key store) and export the public key:

```sh
gpg --quick-gen-key "EDR Bundle Signing <edr-signing@purchaser>" ed25519 sign 2y
gpg --export <KEYID> > .pki/edr-signing.gpg          # goes to every tier via Ansible (roles/edr_repo)
gpg --recv-keys 0572F28B4EF19A043F4CBBE0B22A7FB19CB6CFA1   # Velociraptor release key (vendor check)
pip install ./edrctl cvdupdate jinja2
apt install nsis osslsigncode                               # builds the single-file agent installers
```

Daily:

```sh
staging/prepare.sh                                    # configs, IOC lists (staging/feeds/), edrctl wheel
edrctl bundle build --sources staging/sources.yml --out /media/usb --key <KEYID> \
       --base-manifest /media/usb/last-imported-manifest.json
```

This writes `edr-YYYYMMDD-HHMMSS.full.tar.xz` and, when a base manifest is given, a much smaller
`...delta-from-<base>.tar.xz` containing only changed files. Vendor signatures are checked before anything is
signed (Velociraptor GPG, pinned hashes where given); a failed check stops the build.

## 2. Transfer

Carry the delta (or the full archive the first time) on scanned removable media, or send it through a one-way
data diode. Nothing else needs to cross.

## 3. Import on the Global node

```sh
ansible-playbook playbooks/offline-update.yml -e bundle=/media/usb/edr-20261224-010000.delta-from-edr-20261223-010000.tar.xz
```

`edrctl repo import` extracts into a temporary directory, verifies the signature with the pinned keyring
(`gpgv`), rebuilds a delta from the base bundle using hard links, checks every file's SHA-256 and size, refuses
unlisted files and unsafe archive paths, and only then publishes it on the **staging** channel. Rejections are
written to the hash-chained audit log (`edrctl audit verify /srv/edr-repo/audit.log`).

Copy `manifest.json` of the imported bundle back to the staging PC as `last-imported-manifest.json` for the next delta.

## 4. Test, then roll out region by region

```sh
ansible-playbook playbooks/offline-update.yml -e bundle_id=edr-20261224-010000 -e promote_to=test
# test group endpoints pick it up; check alerts and agent health
ansible-playbook playbooks/offline-update.yml -e bundle_id=edr-20261224-010000 -e promote_to=prod
ansible-playbook playbooks/offline-update.yml -e bundle_id=edr-20261224-010000 -e promote_to=prod -e site=sms1
# ... sms2 .. sms5
```

Each SMS pulls its region's pointer (`edr-sync.timer`, every 30 min), verifies, publishes; each relay pulls from
its SMS inside its transfer window (`22:00-06:00` by default) at its bandwidth limit, verifies, publishes. Endpoints
then update from the relay: Defender every 4 hours (scheduled task), ClamAV via freshclam, Wazuh CTI on the master.

Rollback: `edrctl repo rollback --channel prod [--site sms1]` on the Global node; the tiers follow on their next sync.

## 5. Checks

* `edrctl repo status --root /srv/edr-repo` on any tier - which bundle each channel points to.
* `edrctl report fleet --api https://<master>:55000 --ca .pki/root-ca.pem --target-version 4.14.12` - outdated or stale agents.
* Relay logs: `journalctl -u edr-sync`; Defender: `C:\ProgramData\EDR\defender-update.log`.

## Agent upgrades

Every bundle carries freshly built single-file installers (`agent/` in the payload, served by each relay at
`/agent/`). Upgrade by running the new file again during the maintenance window (GPO/SCCM for Windows,
`ansible-playbook playbooks/agents-linux.yml` for Linux); it upgrades in place. The file crosses each WAN link once.
To sign the Windows setup with the organisation's code-signing certificate, set `EDR_CODESIGN_PFX` and
`EDR_CODESIGN_PASSWORD_FILE` before `edrctl bundle build`. Wazuh's console upgrade (WPK) also works but sends the package across the WAN to
every agent; use it only for small groups.
