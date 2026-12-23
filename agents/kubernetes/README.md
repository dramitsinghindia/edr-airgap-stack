# Container hosts (Docker and Kubernetes) - spec row 4A.11, clause 4.21

Container hosts are covered in two layers:

1. **Node agent** - every Docker host and Kubernetes node runs the Linux installer with `--containers`:
   `agents/linux/install-edr-agent.sh --relay <relay> --group <group> --password-file <f> --containers`.
   This installs the Wazuh agent, Velociraptor client and Falco (modern eBPF) on the host. Falco writes
   JSON events to `/var/log/falco/events.json`, which the Wazuh group config collects when the policy sets
   `container.monitoring: true`. Alerts carry `container.id`, `container.name`, `k8s.pod.name` and
   `k8s.ns.name` (rules 100900/100901). Wazuh's built-in `docker-listener` wodle can add Docker events.
2. **Response** - Velociraptor's container artifacts and `kill-process` / `isolate-host` act on the node;
   stopping a single container: `docker stop <id>` / `crictl stop <id>` through a Velociraptor remote command
   or the `Linux.Remediation.*` artifacts.

For clusters that prefer a DaemonSet, `falco-values.yaml` deploys Falco with the official Helm chart from a
**private, offline registry** (images and chart tarball are added to the bundle by the staging machine).
