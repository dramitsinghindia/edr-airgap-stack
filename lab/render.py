#!/usr/bin/env python3
"""Render the production templates (configs/**/*.j2) with lab values into lab/.state/.

The lab deliberately uses the same templates as the Ansible roles, so the end-to-end
tests exercise exactly the configuration that is deployed.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import jinja2

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "lab" / ".state"
CFG = ROOT / "configs"

ENROLL_PASSWORD = "lab-enrollment-secret"
CLUSTER_KEY = "c98b6ha9b6169zc5f67rae55ae4z5647"
RELAY_IP, RELAY_WAN_IP = "10.30.0.10", "10.20.0.30"
SMS = {"sms1": "10.20.0.21", "sms2": "10.20.0.22"}
VELO1 = "10.20.0.23"

env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(CFG)), undefined=jinja2.StrictUndefined,
                         keep_trailing_newline=True)


def render(template: str, dest: Path, **values) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(env.get_template(template).render(**values))


def pki(*args):
    subprocess.run(["sh", str(ROOT / "deploy/pki/edr-pki.sh"), *args], check=True, stdout=subprocess.DEVNULL)


def main() -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    certs = STATE / "pki"
    if not (certs / "root-ca.pem").exists():
        pki("init", str(certs))
        pki("issue", str(certs), "indexer", "server", "825", "IP:10.10.0.10", "DNS:localhost", "IP:127.0.0.1")
        pki("issue", str(certs), "admin", "client")
        for n, ip in (("master", "10.10.0.11"), ("sms1", SMS["sms1"]), ("sms2", SMS["sms2"])):
            pki("issue", str(certs), n, "both", "825", f"IP:{ip}")
        pki("issue", str(certs), "relay-loc01", "client")
    for n in ("sms1", "sms2"):  # enrollment certs name the relay the agents dial (see ansible/playbooks/pki.yml)
        if not (certs / f"{n}-enroll.pem").exists():
            pki("issue", str(certs), f"{n}-enroll", "server", "825", f"IP:{SMS[n]}", "DNS:edr-relay", f"IP:{RELAY_IP}")
    common_mgr = dict(indexer_hosts=["https://10.10.0.10:9200"], wazuh_cluster_key=CLUSTER_KEY,
                      wazuh_master_address="10.10.0.11", enrollment_password=ENROLL_PASSWORD,
                      vulnerability_detection=False, ar_whitelist=["10.10.0.0/24", "10.20.0.0/24"])
    render("wazuh/manager/ossec.conf.j2", STATE / "master/ossec.conf", wazuh_node_name="master",
           wazuh_node_type="master", **common_mgr)
    for n in SMS:
        render("wazuh/manager/ossec.conf.j2", STATE / f"{n}/ossec.conf", wazuh_node_name=n, wazuh_node_type="worker",
               velociraptor_events_file="/var/log/edr/velociraptor-events.json" if n == "sms1" else "", **common_mgr)
        render("haproxy/sms-tunnel.cfg.j2", STATE / f"{n}/haproxy.cfg", tls_cert="/certs/tunnel.bundle.pem",
               tls_ca="/certs/root-ca.pem", wazuh_local_address="127.0.0.1",
               velociraptor_local_address=VELO1 if n == "sms1" else "127.0.0.1")
    render("haproxy/relay.cfg.j2", STATE / "relay/haproxy.cfg", tls_cert="/certs/relay-loc01.bundle.pem",
           tls_ca="/certs/root-ca.pem", relay_listen_address=RELAY_IP,
           sms_upstreams=[{"name": "sms1", "address": SMS["sms1"]}, {"name": "sms2", "address": SMS["sms2"]}])
    render("nginx/relay-repo.conf.j2", STATE / "relay/nginx.conf", relay_repo_port=8080, edr_repo_root="/srv/edr-repo",
           relay_allowed_networks=["10.30.0.0/24", "127.0.0.1/32"])
    render("wazuh/indexer/opensearch.yml.j2", STATE / "indexer/opensearch.yml", indexer_node_name="indexer",
           indexer_nodes=["indexer"], indexer_bind="10.10.0.10", indexer_snapshot_path="",
           indexer_conf_dir="/usr/share/wazuh-indexer/config", indexer_disk_threshold=False)
    for a in ("agent1", "agent2"):
        render("wazuh/agent/ossec.conf.j2", STATE / f"{a}/ossec.conf", agent_servers=[RELAY_IP], agent_group="loc01-lowbw",
               agent_name=a, enrollment_password=ENROLL_PASSWORD, agent_install_dir="/var/ossec",
               agent_server_ca="/var/ossec/etc/root-ca.pem", agent_os="linux",
               agent_selftest_log="/var/log/edr-selftest.log")
    (STATE / "authd.pass").write_text(ENROLL_PASSWORD + "\n")
    # deployment plan -> location policy, relay cap; policies -> centralized agent.conf for the lab group
    pol = STATE / "policies"
    shutil.rmtree(pol, ignore_errors=True)
    shutil.copytree(ROOT / "lab/policies", pol)
    subprocess.run([sys.executable, "-m", "edrctl.cli", "plan", "render", str(ROOT / "lab/deployment.yml"),
                    "--inventory", str(STATE / "inventory"), "--policies", str(pol),
                    "--report", str(STATE / "deployment-plan.md")], check=True, stdout=subprocess.DEVNULL)
    planned = json.loads(subprocess.run([sys.executable, "-m", "edrctl.cli", "plan", "check", "--json",
                                         str(ROOT / "lab/deployment.yml")], check=True, capture_output=True, text=True).stdout)
    (STATE / "plan.json").write_text(json.dumps(planned, indent=2))
    (STATE / "edr_cap_kbps").write_text(f"{planned['plan']['locations'][0]['cap_kbps']}\n")
    subprocess.run([sys.executable, "-m", "edrctl.cli", "policy", "render", "--policy-dir", str(pol),
                    "--out", str(STATE / "shared")], check=True, stdout=subprocess.DEVNULL)
    # IOC lists (empty placeholders unless lab/iocs.csv exists)
    ioc_args = ["--csv", str(ROOT / "lab/iocs.csv")] if (ROOT / "lab/iocs.csv").exists() else []
    subprocess.run([sys.executable, "-m", "edrctl.cli", "ioc", "import", *ioc_args, "--out", str(STATE / "ioc")],
                   check=True, stdout=subprocess.DEVNULL)
    # SSH keys for the tiered sync (Global <- SMS <- relay)
    ssh = STATE / "ssh"
    if not (ssh / "id_ed25519").exists():
        ssh.mkdir(parents=True, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh / "id_ed25519")], check=True)
        hosts = []
        for h, ip in (("global-repo", "10.20.0.12"), ("sms1-repo", "10.20.0.24")):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh / f"hostkey-{h}")], check=True)
            pub = (ssh / f"hostkey-{h}.pub").read_text().split()
            hosts.append(f"{h},{ip} {pub[0]} {pub[1]}")
        (ssh / "known_hosts").write_text("\n".join(hosts) + "\n")
    shutil.copytree(ROOT / "configs/wazuh/active-response", STATE / "active-response", dirs_exist_ok=True)
    for p in STATE.rglob("*"):
        if p.is_file():
            p.chmod(0o600 if p.name == "id_ed25519" or p.name.startswith("hostkey-") and not p.name.endswith(".pub") else 0o644)
    for p in (STATE / "active-response").iterdir():
        p.chmod(0o755)
    for p in (STATE / "pki").glob("*key*"):
        p.chmod(0o644)  # lab only: containers run the services as non-root users
    print(f"rendered lab configuration into {STATE}")


if __name__ == "__main__":
    main()
