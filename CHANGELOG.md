# Changelog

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
