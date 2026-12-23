"""Global tier and tunnels: cluster formed, indexer healthy, tunnel enforces mutual TLS."""
from lab import STATE, Api, sh, wait


def test_cluster_has_master_and_both_sms_workers():
    out = sh("master", "/var/ossec/bin/cluster_control -l").stdout
    assert "master" in out and "sms1" in out and "sms2" in out, out


def test_custom_rules_and_ioc_lists_loaded_on_workers():
    for node in ("sms1", "sms2"):
        sh(node, "test -s /var/ossec/etc/rules/0900-edr_rules.xml && test -s /var/ossec/etc/lists/edr-ioc-sha256")
        log = sh(node, "grep -c 'CRITICAL\\|ERROR: (1' /var/ossec/logs/ossec.log || true").stdout.strip()
        assert log in ("0", ""), sh(node, "grep 'CRITICAL\\|ERROR: (1' /var/ossec/logs/ossec.log").stdout


def test_api_reachable_and_cluster_healthy():
    api = Api()
    nodes = api.call("GET", "/cluster/nodes")["data"]["affected_items"]
    assert {n["name"] for n in nodes} >= {"master", "sms1", "sms2"}


def test_tunnel_rejects_client_without_certificate():
    # Under TLS 1.3 the server checks the client certificate after the handshake, so the client
    # must send data and wait for the server's answer: alert 116 "certificate required".
    no_cert = sh("relay1", "(printf x; sleep 3) | timeout 10 openssl s_client -connect 10.20.0.21:11514 "
                           "-CAfile /lab/pki/root-ca.pem -verify_return_error -brief 2>&1; echo rc=$?", check=False).stdout
    with_cert = sh("relay1", "(sleep 3) | timeout 10 openssl s_client -connect 10.20.0.21:11514 -CAfile /lab/pki/root-ca.pem "
                             "-cert /lab/pki/relay-loc01.pem -key /lab/pki/relay-loc01-key.pem -verify_return_error "
                             "-brief 2>&1", check=False).stdout
    assert "TLSv1.3" in with_cert and "alert" not in with_cert.lower(), with_cert
    low = no_cert.lower()
    # OpenSSL 3.2+ prints the alert; 3.0 (Debian 12) reports the server closing the connection
    assert ("certificate required" in low or "alert number 116" in low
            or ("connection closed by server" in low and "rc=0" not in low)), no_cert


def test_tunnel_refuses_weak_tls():
    out = sh("relay1", "echo | openssl s_client -connect 10.20.0.21:11514 -tls1_1 -brief 2>&1; true", check=False).stdout
    assert "TLSv1.1" not in out or "alert" in out.lower() or "error" in out.lower(), out


def test_relay_shaper_installed():
    out = sh("relay1", "tc class show dev $(ip -o -4 addr show | awk '$4 ~ /^10.20.0.30\\// {print $2}')").stdout
    cap = (STATE / "edr_cap_kbps").read_text().strip()      # planned by edrctl from lab/deployment.yml
    assert "htb" in out and f"rate {cap}Kbit" in out, out


def test_endpoints_have_no_route_except_relay():
    wait(lambda: sh("agent1", "true", check=False).returncode == 0, 120, what="agent1 container")
    r = sh("agent1", "timeout 5 bash -c 'echo > /dev/tcp/10.20.0.21/1514' 2>&1; echo rc=$?", check=False)
    assert "rc=0" not in r.stdout, "endpoint must not reach the SMS directly"
