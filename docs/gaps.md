# Gaps and options

The [compliance matrix](compliance-matrix.md) lists every clause. These are the clauses this open-source stack
does **not** meet, and the realistic options.

| Clause(s) | Gap | Options |
|---|---|---|
| 6.10-6.13 | **No DLP** (content inspection, channels, user justification) | (a) Windows: Microsoft Purview endpoint DLP needs Microsoft cloud - not usable air-gapped. (b) A separately procured on-premise DLP. (c) Partial controls already here: USB write-block, BitLocker To Go enforcement, device-installation policies, file-copy telemetry. |
| 4.6 | No per-device uninstall password / token | Restrict local admin rights by GPO; agent stop/removal raises alerts (rule 100600, disconnection). |
| 6.7 | No temporary or offline device-access approval codes | Time-limited GPO exception groups applied by the help desk. |
| 7.5 | No offline file-reputation database | IOC hash lists (edrctl ioc import) and YARA; Defender's local intelligence. |
| 7.13 | No built-in case management | Integrate an on-premise open-source case tool (e.g. DFIR-IRIS) with Wazuh alerts via its API. |
| 2.8, 4.11 | **Events produced during a WAN outage are partly lost** (measured: about half of a 15-minute outage, `docs/wan-measurements.md`). The Wazuh agent drops events while it cannot reach a manager; protection on the endpoint and file-integrity/inventory state are not affected | (a) Send the critical detections (Defender, decoys, ClamAV) a second way through the Velociraptor client, which buffers on disk and forwards on reconnect (`Custom.EDR.ForwardToWazuh` exists for the reverse path). (b) After an outage, collect the endpoints' local logs for the outage window with a Velociraptor hunt. (c) A local Wazuh worker at locations where this matters (heavier: cluster traffic over the WAN). (d) Re-test with each new Wazuh agent version: CI job *wan* measures it. |
| 5.4 (part) | No automatic restore of files encrypted by ransomware | Controlled folder access prevents most encryption; Windows VSS + backup policy; auto-isolation limits spread. |
| 5.6 (part) | No virtual patching / host IPS | CVE inventory drives patching; Windows Firewall rules by GPO for exposed services. |
| 2.17 (part) | Alerts and telemetry share the Wazuh channel | Lower telemetry level (and EPS) on slow links keeps alert latency low. |
| 2.26 (part) | Two hops use product AES framing instead of TLS (agent->relay on the LAN; master<->worker) | LAN segment is local; master<->worker can run inside an IPsec/WireGuard tunnel where policy requires TLS-equivalent. |
| 3.2 / 5.2 (part) | No machine-learning engine on Linux, macOS, FreeBSD | Behaviour rules (auditd + Wazuh), ClamAV, YARA hunts. |
| 4.1 | Several cooperating agents run as separate services | One installer file per platform deploys and configures all of them in one step; one console manages them. |
| 4.7 (part) | No MSI package | The setup .exe works with GPO startup scripts, SCCM/MECM and Intune; an MSI wrapper can be added for GPO software installation. |

Commercial clauses (section 9: hardware, licences, OEM support, MAF, references, MITRE evaluations) do not apply to
an in-house open-source build; they are marked N/A in the matrix.
