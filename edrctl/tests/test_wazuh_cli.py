import json
import shutil
import ssl
import subprocess
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from edrctl import cli, wazuh
from edrctl.errors import EdrError

AGENTS = [
    {"id": "000", "name": "master", "version": "Wazuh v4.14.12", "status": "active"},
    {"id": "001", "name": "pc-loc01-01", "ip": "10.1.1.21", "version": "Wazuh v4.14.12", "status": "active",
     "lastKeepAlive": "2026-12-23T10:00:00+00:00", "node_name": "sms1"},
    {"id": "002", "name": "pc-loc01-02", "ip": "10.1.1.22", "version": "Wazuh v4.14.9", "status": "active",
     "lastKeepAlive": "2026-12-23T10:00:00+00:00", "node_name": "sms1"},
    {"id": "003", "name": "srv-loc07-01", "ip": "10.7.1.5", "version": "Wazuh v4.14.12", "status": "disconnected",
     "lastKeepAlive": "2026-12-01T10:00:00+00:00", "node_name": "sms3"},
]


def test_fleet_report():
    now = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
    rep = wazuh.fleet_report([a for a in AGENTS if a["id"] != "000"], "4.14.12", 7, now)
    assert [a["id"] for a in rep["outdated"]] == ["002"]
    assert [a["id"] for a in rep["stale"]] == ["003"]
    assert rep["by_node"] == {"sms1": 2, "sms3": 1}


def test_unmanaged(tmp_path):
    inv = tmp_path / "ad.csv"
    inv.write_text("Name,IPv4Address\nPC-LOC01-01,10.1.1.21\nPC-LOC09-04,10.9.1.4\nsrv-loc07-01.corp.local,\n")
    assert wazuh.unmanaged(AGENTS, str(inv)) == [{"name": "pc-loc09-04", "ip": "10.9.1.4"}]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/security/user/authenticate" and self.headers.get("Authorization", "").startswith("Basic "):
            self._send({"data": {"token": "tok"}})
        else:
            self._send({}, 401)

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer tok":
            return self._send({}, 401)
        self._send({"data": {"affected_items": AGENTS, "total_affected_items": len(AGENTS)}})


@pytest.fixture
def api_server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl missing")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                   check=True, capture_output=True)
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"https://localhost:{srv.server_address[1]}", str(crt)
    srv.shutdown()


def test_api_client_over_tls(api_server, capsys, monkeypatch):
    url, ca = api_server
    api = wazuh.WazuhAPI(url, "u", "p", ca_file=ca)
    assert [a["id"] for a in api.agents()] == ["001", "002", "003"]
    monkeypatch.setenv("WAZUH_API_PASSWORD", "p")
    rc = cli.main(["report", "fleet", "--api", url, "--ca", ca, "--target-version", "4.14.12"])
    assert rc == 1 and '"outdated"' in capsys.readouterr().out


def test_api_refuses_plain_http():
    with pytest.raises(EdrError, match="https"):
        wazuh.WazuhAPI("http://master:55000", "u", "p")


def test_api_rejects_untrusted_cert(api_server):
    url, _ = api_server
    with pytest.raises(EdrError):
        wazuh.WazuhAPI(url, "u", "p")


def test_cli_budget_and_shaper(capsys, tmp_path):
    assert cli.main(["bandwidth", "budget", "--link-kbps", "64", "--cap-kbps", "16", "--endpoints", "14",
                     "--level", "minimal", "--update-mb", "5"]) == 0
    assert "OK" in capsys.readouterr().out
    assert cli.main(["shaper", "render-relay", "--iface", "eth0", "--cap-kbps", "16"]) == 0
    assert "htb" in capsys.readouterr().out
    assert cli.main(["repo", "rollback", "--root", str(tmp_path / "r")]) == 2  # nothing to roll back


def test_cli_audit(tmp_path, capsys):
    from edrctl import audit
    log = tmp_path / "a.log"
    audit.record(log, "x")
    assert cli.main(["audit", "verify", str(log)]) == 0
    assert cli.main(["audit", "export", str(log)]) == 0
    assert "action" in capsys.readouterr().out
