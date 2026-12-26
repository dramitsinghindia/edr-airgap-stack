# Documentation

Kavach EDR documentation, by who needs it. (The product name is configurable; see [branding.md](branding.md).)

## Start here

| If you want to... | Read |
|---|---|
| Understand the system in ten minutes | [quick-start.md](quick-start.md), then [architecture.md](architecture.md) |
| Install the agent on a computer | [endpoint-installation-guide.md](endpoint-installation-guide.md) (one page, for site staff) |
| Configure, deploy and run the whole system | [user-manual.md](user-manual.md) |
| Find a quick answer or a term | [faq.md](faq.md) |
| See which attacks are detected, and how that is tested | [attack-coverage.md](attack-coverage.md), [detections.md](detections.md) |
| See how a slow or broken WAN link behaves, measured | [releasing.md](releasing.md) | What a GitHub release contains (reference installers, edrctl, checksums); production installers; cutting a release |
| [wan-measurements.md](wan-measurements.md) |
| See what changed | [../CHANGELOG.md](../CHANGELOG.md) |

## By role

| Role | Documents |
|---|---|
| **EDR administrator** (plans, deploys, keeps it healthy) | [user-manual.md](user-manual.md) chapters 3-6 and 11-13, [deployment-runbook.md](deployment-runbook.md), [operations.md](operations.md), [security-hardening.md](security-hardening.md), [bandwidth.md](bandwidth.md), [edrctl-reference.md](edrctl-reference.md) |
| **Update officer** (moves signed updates across the air gap) | [offline-updates.md](offline-updates.md), [user-manual.md](user-manual.md) chapter 10 |
| **SOC analyst** (alerts, investigation, response) | [user-manual.md](user-manual.md) chapters 7-9 and 14, [attack-coverage.md](attack-coverage.md) |
| **Detection engineer** (rules and their tests) | [detections.md](detections.md), [attack-coverage.md](attack-coverage.md) |
| **Regional administrator** (one SMS and its locations) | [user-manual.md](user-manual.md) chapters 7, 11 and 13, [operations.md](operations.md) |
| **Site technician** (installs endpoints) | [endpoint-installation-guide.md](endpoint-installation-guide.md) |
| **Evaluator / procurement / auditor** | [compliance-matrix.md](compliance-matrix.md), [gaps.md](gaps.md), [poc-atp.md](poc-atp.md), [deployment-plan.md](deployment-plan.md), [decisions.md](decisions.md), [../THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md), [../VERSIONS.yml](../VERSIONS.yml) |

## All documents

| Document | Contents |
|---|---|
| [quick-start.md](quick-start.md) | Try the system in the lab; the production path in ten steps |
| [user-manual.md](user-manual.md) | The complete manual: configuration, policies, deployment, endpoints, SOC work, response, hunting, updates, bandwidth, reports, troubleshooting, reference tables |
| [endpoint-installation-guide.md](endpoint-installation-guide.md) | Installing, checking, upgrading and removing the agent on Windows, Linux, macOS and FreeBSD |
| [architecture.md](architecture.md) | Tiers, data flows, ports, sizing approach, security model |
| [deployment-runbook.md](deployment-runbook.md) | From bare servers to enrolled endpoints, step by step |
| [deployment-plan.md](deployment-plan.md) | *Generated* plan of the example deployment: hardware per node, load per SMS, budget per location |
| [offline-updates.md](offline-updates.md) | Building, carrying, importing and rolling out signed update bundles; agent upgrades |
| [operations.md](operations.md) | Daily routine, response actions, WAN monitoring, disaster recovery, backups |
| [bandwidth.md](bandwidth.md) | What crosses the WAN, restart bursts, planning a location |
| [wan-measurements.md](wan-measurements.md) | *Generated* lab measurements: quiet operation, bursts, an impaired link, a link outage, decoy isolation |
| [detections.md](detections.md) | How detections are tested against ATT&CK techniques; how to add a case and a rule; rule-writing notes |
| [attack-coverage.md](attack-coverage.md) | *Generated* result per technique and per everyday-activity case, with the rule that fires; Navigator layer in [attack-navigator-layer.json](attack-navigator-layer.json) |
| [security-hardening.md](security-hardening.md) | FIPS, TLS, PKI, secrets, RBAC, MFA, agent protection, audit |
| [branding.md](branding.md) | Product name and artwork: what is renamed, what is not, obligations |
| [edrctl-reference.md](edrctl-reference.md) | *Generated* reference of every `edrctl` command |
| [compliance-matrix.md](compliance-matrix.md) | *Generated* status of every specification clause, with evidence |
| [gaps.md](gaps.md) | What the system does not do, and the options |
| [poc-atp.md](poc-atp.md) | Proof-of-concept and acceptance tests, automated and manual |
| [decisions.md](decisions.md) | Why each design choice was made |
| [faq.md](faq.md) | Frequently asked questions and glossary |

Generated documents are rebuilt from the code or the deployment file and checked by CI; edit their sources,
not the documents.
