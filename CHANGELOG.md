# Changelog

## 1.1.0 - 2026-12-24

### Detection
- **ATT&CK detection tests.** `detections/cases/` holds 59 attack-technique cases (Windows Sysmon, Security,
  System, Defender events; Linux audit records and syslog) and 16 everyday-administration cases. CI job
  *detections* replays them through a manager with the production rules and fails on any missed technique
  or false positive. Coverage page with the rule per technique and an ATT&CK Navigator layer:
  `docs/attack-coverage.md`. Method and rule-writing notes: `docs/detections.md`.
- **New rules 101000-101117** (`0910-edr_attack_rules.xml`): before them 12 of the 59 cases were detected,
  now all 59. Windows: encoded and download-cradle PowerShell, Office spawning shells, script hosts, WMI and
  WinRM execution, LOLBins (mshta, regsvr32, rundll32, certutil, bitsadmin), Run keys, scheduled tasks and
  services in user folders, Defender/firewall/Sysmon/audit-policy tampering, log clearing, masquerading,
  thread injection, LSASS/SAM/NTDS credential theft, domain discovery, SSH tunnels, rclone exfiltration,
  stopping backup and security services. Linux: reverse shells, netcat, programs in /tmp, download-and-run,
  setuid, shadow file access, EDR service stops, log and history wiping, authorized_keys, cron, systemd
  units, account files, sudoers, kernel modules, ptrace, EDR configuration changes. Corrected ATT&CK mappings
  of four Wazuh rules.
- **Ransomware decoys.** The installers place hidden decoy files in users' Documents folders (Linux: home
  folders, /root, /srv, /opt); any change, deletion or rename raises alert 100310/100311 and isolates the
  endpoint automatically (measured in the lab: alert after 5 s, isolated after 11 s over a 32 kbit/s link).
  Policy key `decoys.enabled`; installer options `/NODECOYS`, `--no-decoys`.

### WAN behaviour (measured)
- New CI job *wan* measures a location under a satellite-like link (600 ms, 1 % loss), a 1,000-event
  burst and a 15-minute silent outage: `docs/wan-measurements.md`.
- **Found: events lost during a link outage** (a Wazuh agent limitation). In a 15-minute silent outage about
  half the events an endpoint produced never arrived: the agent drops events while it cannot reach a manager.
  The relay now refuses agents while no SMS is reachable and rechecks a down SMS every 20 s (so nothing is
  sent into a dead link and the link is used again within seconds); the loss stayed about the same in three
  runs (47-54 %). Options in `docs/gaps.md`.
- Measured on a quiet 32 kbit/s link: 205 bytes per small event on the wire; 1.7 s median from event to
  alert over 600 ms delay and 1 % loss; about 3 minutes of busy link after agents restart.
- Planner: planning figure per event raised from 180 to 250 bytes (the measured 205 is for small events);
  per-agent event rate never below 50/s, Wazuh's minimum, which silently replaced lower settings.

### Packages and releases
- New workflow **Packages and release** (`.github/workflows/release.yml`): builds the single-file installers
  from the real, signature-checked vendor files, the edrctl wheel and source package, SHA256SUMS and the
  release notes; tests the Linux installer (dry run) and the Windows setup (silent what-if); publishes the
  GitHub release on a version tag. Guide: `docs/releasing.md`.
- Installers built without the deployment's root CA (the public reference builds) take it from the
  location's relay, checked against the relay's signed bundle manifest; packages built by the bundle keep
  the CA inside.

### Fixed
- Bundle sources for Velociraptor: downloads now follow GitHub's redirects (`curl -L`) and verify the
  signature of the compressed file. The Linux ARM64 build is `linux-arm64` (Velocidex publishes no static
  ARM64 build), and FreeBSD uses 0.77.1, the latest FreeBSD build published (`VERSIONS.yml`
  `velociraptor_freebsd`). A real bundle build would have failed on all three; CI built from test files only.
- File integrity rules used the alert field names (`syscheck.path`, `syscheck.sha256_after`) that rules
  cannot match: the IOC-on-file-write rule 100203 never fired. Now `file` / `sha256`, tested in the lab
  (known-bad file written → alerted and quarantined).
- Rules lint: an undeclared `$name` in a rules file (read as an XML variable) stops the manager from
  starting; `tools/attack_report.py --check` and CI now catch it.

## 1.0.0 - 2026-12-24

First release of Kavach EDR, the air-gapped EDR stack.

### Platform
- Global tier (manager, console, master update repository), indexer cluster (1 or 3+ nodes), any number of
  Site Management Servers, one relay per location, optional DR site. Component versions in `VERSIONS.yml`.
- Endpoint coverage: Windows, Windows Server, Linux (x86-64, ARM64), macOS, FreeBSD, Docker and Kubernetes hosts.
- Detection rules for malware, ransomware behaviour, lateral movement, credential access, IOC matches,
  device control and tampering; automatic isolation and quarantine; regional hunting with alerts forwarded
  to the console.

### Configuration
- One deployment file (`deployment/deployment.yml` + location register CSV) describes the estate; no size is
  built in. `edrctl plan check` derives each location's SMS, standby, cap, telemetry level and event rate,
  includes growth headroom, reports remaining room and refuses plans that cannot work; `edrctl plan render`
  generates the Ansible inventory, location policies, sizing report and installer branding.
- Configurable product branding: console title, logos, login page, PDF reports, installer files and
  endpoint service display names.

### Endpoints
- One installer file per platform (`<Product>-Setup.exe`, `<short>-edr-agent-<platform>.run`) built into
  every bundle and served by each relay; only the relay address and enrollment password are needed.

### Updates and distribution
- Signed offline bundles with deltas, staged channels (staging, test, prod, per region) and rollback;
  tiered pull distribution with bandwidth caps, transfer windows and re-verification at every tier;
  tamper-evident audit log.

### Quality
- 98 unit tests (`edrctl`), package build and tamper tests, Windows script analysis and quarantine test,
  and a 34-test end-to-end lab built from the production templates, all run in CI on every change.

### Defects found by the end-to-end lab and fixed before release
- Relays could not serve updates (bundle directories created with mode 0700).
- Custom Windows rules were pre-empted by built-in rules; Windows event field names are camelCase in 4.14.
- Agent enrollment through a relay needs SMS certificates that name the relays.
- Re-synchronisation after an agent restart saturated slow links; state sync is now rate-limited and the
  event rate derived from each location's cap.
- Identical files re-downloaded for a new bundle were not de-duplicated.
- Console actions over slow links reported a timeout although they succeeded (API timeout now 60 s).
- Hunting server API clients needed an extra role; the hunting server tried to reach the internet.
- An SMS did not cap traffic to locations it serves as standby.
- The Windows setup log path was not resolved.

### Known limitations
See [docs/gaps.md](docs/gaps.md): no data-loss prevention, no per-device uninstall password, no temporary
device-access codes, no offline file-reputation service, no built-in case management, no MSI package yet, macOS
installer is a self-extracting file rather than a .pkg. Default artwork is a placeholder.
