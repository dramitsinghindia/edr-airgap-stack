# Container hosts (Docker and Kubernetes) - spec row 4A.11, clause 4.21

Container hosts are covered in two layers:

1. **Node agent** - every Docker host and Kubernetes node runs the single-file Linux installer with
   `--containers`: `sudo sh <short>-edr-agent-linux-x86_64.run --relay <relay> --password-file <f> --containers`
   (from `http://<relay>:8080/agent/`). This installs the agent, the response agent and Falco (modern eBPF). Falco writes
   JSON events to `/var/log/falco/events.json`, which the Wazuh group config collects when the policy sets
   `container.monitoring: true`. Alerts carry `container.id`, `container.name`, `k8s.pod.name` and
   `k8s.ns.name` (rules 100900/100901). Wazuh's built-in `docker-listener` wodle can add Docker events.
2. **Response** - Velociraptor's container artifacts and `kill-process` / `isolate-host` act on the node;
   stopping a single container: `docker stop <id>` / `crictl stop <id>` through a Velociraptor remote command
   or the `Linux.Remediation.*` artifacts.

For clusters that prefer a DaemonSet, `falco-values.yaml` deploys Falco with the official Helm chart from a
**private, offline registry** (images and chart tarball are added to the bundle by the staging machine).
