# Branding

Kavach EDR is assembled from open-source components (listed in
[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)). What users see carries the product name and artwork
set in `deployment/deployment.yml`:

```yaml
branding:
  product_name: Kavach EDR             # max 36 characters
  short_name: kavach                   # endpoint service and file names
  organisation: ""                     # login page subtitle
  logo: branding/logo.svg              # SVG or PNG, about 300 x 70, max 1 MB
  mark: branding/mark.svg              # square, SVG or PNG
  report_logo: branding/report-logo.png   # PNG or JPG
  report_header: "Kavach EDR\nSecurity report"   # 3 lines x 40 characters
  report_footer: "Kavach EDR - confidential"     # 2 lines x 50 characters
```

The files in `deployment/branding/` are **placeholders**: replace them with the organisation's artwork.

Apply a change:

```sh
edrctl plan check  deployment/deployment.yml
edrctl plan render deployment/deployment.yml --inventory ansible/inventories/production \
       --policies policies --report docs/deployment-plan.md --configs configs
cd ansible
ansible-playbook playbooks/global.yml                    # console
ansible-playbook playbooks/sms.yml --tags velociraptor   # response agent names in new client configurations
```

Endpoints receive the new names the next time the installer runs; `configs/branding.json` travels in the
next signed bundle (`staging/prepare.sh` copies it).

## What carries the product name

| Where | How | Survives component upgrades |
|---|---|---|
| Console browser title, favicon, loading screen, header mark | `opensearchDashboards.branding` in `opensearch_dashboards.yml` (roles/wazuh_dashboard) | yes, Ansible re-applies |
| Console login page (title, subtitle, logo) | `opensearch_security.ui.basicauth.login` | yes |
| Console app logo and health-check logo | `customization.logo.app`, `customization.logo.healthcheck` in the app's `wazuh.yml` | yes |
| PDF reports: logo, header, footer | `customization.logo.reports`, `customization.reports.header/footer` | yes in 4.x; Wazuh 5.x drops report customisation |
| Windows: agent service | display name "Kavach EDR agent" and description (service name stays `WazuhSvc`) | re-run the installer after an agent upgrade |
| Linux: agent service | unit description "Kavach EDR agent" (systemd drop-in; unit stays `wazuh-agent`) | yes |
| Response agent (all OS) | service, binary and folder `kavach-responder` (Windows: `C:\Program Files\Kavach EDR\kavach-responder.exe`; macOS `com.kavach.responder`; FreeBSD `kavach_responder`) | yes |
| Windows scheduled task | `\Kavach EDR\Defender update` | yes |
| Installer files and messages | `KavachEDR-Setup.exe`, `kavach-edr-agent-<platform>.run`; setup window title, file properties, `[Kavach EDR install] ...` | yes |
| Detection rule texts | neutral wording ("Hunt: ...", "EDR agent stopped") | yes |
| Deployment plan report | title includes the product name | yes |

## What keeps its own name, and why

| Item | Why it is not renamed |
|---|---|
| Agent internals: service `WazuhSvc` / `wazuh-agent`, folders `ossec-agent` / `/var/ossec`, process names | Renaming requires rebuilding the agent from source. The upstream installer and upgrade packages expect these names, so every security update would need a rebuild and re-test. Advice on the Wazuh community list is likewise to change only the display name. |
| Console: a few built-in labels and menu entries that contain "Wazuh" | Not configurable in 4.14; changing them means maintaining a fork of the dashboard app. |
| Hunting console (Velociraptor GUI) logo | Not configurable; used by a small number of investigators. |
| Alert e-mail subject ("Wazuh notification ...") | Fixed in the manager; rewrite it at the mail relay if required. |
| Sysmon (`Sysmon64`), Microsoft Defender, ClamAV, Falco | Third-party products running under their own names and licences; Sysmon's licence does not permit modification. |
| Package names in `Programs and Features` / `rpm -qa` / `dpkg -l` | Upstream signed packages are installed unmodified, which keeps their vendor signatures valid. |
| Server-side packages and services (`wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`, `velociraptor`) | Administrators only; renaming would break upstream upgrade paths. |

## Obligations when distributing a renamed product

This is not legal advice; have the organisation's legal or procurement team confirm.

* **Licences continue to apply.** Keep the components' copyright and licence notices
  ([THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)); for GPL/AGPL components that are modified and
  distributed, provide their source. This repository modifies none of them: it configures and packages
  the upstream releases.
* **Trademarks.** Using the product's own name rather than "Wazuh" for the combined system is in line
  with Wazuh's trademark policy, which does not allow its marks to be used in a way that could be confused
  with Wazuh's own products. Component names may still be used to describe what the system is built on.
* **Procurement.** In a tender or evaluation, describe Kavach EDR as built on these components and attach
  the bill of materials (THIRD-PARTY-NOTICES.md and VERSIONS.yml), so it is not mistaken for an original
  product.
