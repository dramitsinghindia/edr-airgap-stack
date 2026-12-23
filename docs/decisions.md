# Decision log

Decisions taken while building the stack, with the reasons. Revisit any of them with the purchaser.

| # | Decision | Why | Alternatives considered |
|---|---|---|---|
| 1 | Build from open-source engines (Wazuh, Velociraptor, Defender/ClamAV, Sysmon, Falco) plus our own control plane (`edrctl`) | A commercial-grade single-binary EDR with kernel sensors for five OS families is a multi-year effort; these engines are mature, auditable and run fully offline. The missing part for this network - offline signed updates, tiered distribution over slow links, per-location caps - is what `edrctl` adds. | Writing agents from scratch; a commercial EDR (needs the tender). |
| 2 | Wazuh **4.14.12**, not 5.0.0 | 5.0.0 was released on 2026-12-15 with a new architecture (HTTPS agent transport, new config layout). 4.14 is mature and still patched (4.14.12 on 2026-12-21). | 5.0 after it matures; re-evaluate in 2027. |
| 3 | One Wazuh cluster: master at Global, one worker per SMS | Gives the single Global view and policy source the spec asks for, with analysis and response in each region. | Five independent managers (no single view). |
| 4 | **Independent Velociraptor server per region** | Velociraptor's multi-frontend mode is experimental and needs a shared filestore, which cannot work across slow WAN links. Regional servers keep hunting local; results are forwarded into the Global alert stream. | One central server (all hunt traffic over the WAN); multi-frontend with NFS (unworkable at 64 kbps). |
| 5 | Relay = single egress per location, with an HAProxy **mutual-TLS tunnel** to the SMS | Lets one HTB tree cap and prioritise all EDR traffic of a location, wraps Wazuh's AES protocol in TLS 1.3 over the WAN, and gives SMS failover through HAProxy backup servers. | Shaping on routers (not ours to manage); agents direct to SMS (no per-location cap). |
| 6 | Passive health checks on the tunnel | An active TLS check every few seconds would itself use a noticeable share of a 64 kbps link. | Frequent active checks. |
| 7 | **Pull** model between tiers (rsync over SSH, `rrsync -ro`) | Downstream nodes control their own transfer windows and caps; the upstream exposes a read-only, path-restricted view; rsync gives deltas and resume. | Push from Global (needs write access to every node). |
| 8 | Every tier re-verifies bundles (OpenPGP over a SHA-256 manifest, `gpgv` with a pinned keyring) | A compromised SMS cannot poison its relays; tested in the lab. | Verify only at import. |
| 9 | `rsync --checksum` | Found in testing: two manifests built in the same second had equal size and mtime, so the quick check hard-linked the old manifest; signature verification caught it. Checksums cost CPU, not bandwidth. | Size+mtime quick check (unsafe). |
| 10 | Defender updates via HTTP from the relay + scheduled task running the signed `mpam-fe.exe` | Recent Windows blocks guest SMB, and SYSTEM-context access to a Samba share would need the relay in the domain. Microsoft documents running the package directly as a manual update. Each file is hash- and Authenticode-checked first. | UNC file share (Defender `FileShares` source). |
| 11 | Static (musl) Velociraptor build | The 0.77.4 standard Linux build targets Ubuntu 26.04+; the static build runs on every supported distribution. | Per-distribution builds. |
| 12 | Isolation by host firewall (nftables / iptables / pf / Windows Firewall), keeping only relay/SMS addresses | Works on every OS without kernel drivers; addresses come from the agent's own config, so the response channel survives. | Network isolation on switches (outside our control). |
| 13 | Encrypted quarantine (AES-256; DPAPI-protected key on Windows) | Spec 5.11; files cannot run or be read while quarantined; restore is possible. | Moving files to a folder. |
| 14 | Lab and CI use the **same templates** as production | The end-to-end tests then prove the deployed configuration, not a copy. | A separate demo setup. |
| 15 | Bundles signed by the purchaser's offline key, not "OEM-signed" | An open-source stack has no OEM; vendor signatures (Microsoft, Wazuh, Velocidex, Cisco/ClamAV) are checked at staging before the purchaser signs. | - |
