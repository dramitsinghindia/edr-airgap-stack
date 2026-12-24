# Third-party notices

Kavach EDR (this repository, MIT licence) configures, packages and distributes the following components.
They are used **unmodified** in the versions pinned in [VERSIONS.yml](VERSIONS.yml) and remain under their
own licences and trademarks. Source for each is available from the project's repository below; for an
air-gapped site, the source archives of the pinned versions can be added to the offline bundle.

| Component | Version | Used for | Licence | Source |
|---|---|---|---|---|
| Wazuh manager, agent, indexer, dashboard app | 4.14.12 | analysis, agents, alert store, console | GPL-2.0 (manager, agent, dashboard app); Apache-2.0 (indexer, based on OpenSearch) | https://github.com/wazuh/wazuh, https://github.com/wazuh/wazuh-indexer, https://github.com/wazuh/wazuh-dashboard, https://github.com/wazuh/wazuh-dashboard-plugins |
| OpenSearch / OpenSearch Dashboards | as bundled by Wazuh 4.14.12 | indexer and console foundation | Apache-2.0 | https://github.com/opensearch-project |
| Filebeat OSS | 7.10.2 | alert shipping from managers to the indexer | Apache-2.0 | https://github.com/elastic/beats |
| Velociraptor | 0.77.4 | response agent, hunting and forensics | AGPL-3.0 | https://github.com/Velocidex/velociraptor |
| ClamAV | 1.4.7 | anti-malware on Linux and FreeBSD | GPL-2.0 | https://github.com/Cisco-Talos/clamav |
| Falco | 0.45.2 | container runtime security | Apache-2.0 | https://github.com/falcosecurity/falco |
| Sysmon | 15.3 | Windows telemetry | Sysinternals Software Licence Terms (freeware, Microsoft) | https://learn.microsoft.com/sysinternals/downloads/sysmon |
| Microsoft Defender Antivirus | part of Windows | Windows anti-malware | Windows licence | - |
| HAProxy | distribution package | mTLS tunnel on relays and SMS | GPL-2.0 | https://github.com/haproxy/haproxy |
| nginx | distribution package | update cache on relays | BSD-2-Clause | https://github.com/nginx/nginx |
| rsync | distribution package | tiered update distribution | GPL-3.0 | https://github.com/RsyncProject/rsync |
| GnuPG | distribution package | bundle signatures | GPL-3.0 | https://gnupg.org |
| PyYAML, defusedxml | from PyPI | edrctl dependencies | MIT, PSF-2.0 | https://github.com/yaml/pyyaml, https://github.com/tiran/defusedxml |
| Ansible | admin host | deployment | GPL-3.0 | https://github.com/ansible/ansible |

Wazuh is a trademark of Wazuh, Inc. Velociraptor is a trademark of Rapid7, Inc. OpenSearch is a trademark of
LF Projects, LLC. ClamAV is a trademark of Cisco Systems, Inc. Falco is a project of the Cloud Native
Computing Foundation. Sysmon, Microsoft Defender and Windows are trademarks of Microsoft Corporation. Their
use here identifies the components; it does not imply endorsement.

The product name and artwork of Kavach EDR are set in `deployment/deployment.yml`; see
[docs/branding.md](docs/branding.md).
