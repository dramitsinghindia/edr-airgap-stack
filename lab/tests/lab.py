"""Helpers for the end-to-end tests: docker exec, the Wazuh API and alert polling."""
from __future__ import annotations

import base64
import json
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
STATE = LAB / ".state"
COMPOSE = ["docker", "compose", "-p", "edrlab", "-f", str(LAB / "docker-compose.yml")]
API = "https://127.0.0.1:55000"
API_USER, API_PASS = "wazuh-wui", "MyS3cr37P450r.*-"
INDEXER = "https://127.0.0.1:9200"
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE  # lab only: the API uses the image's self-signed certificate


def sh(service: str, cmd: str, check: bool = True, timeout: int = 300, user: str | None = None) -> subprocess.CompletedProcess:
    args = [*COMPOSE, "exec", "-T"]
    if user:
        args += ["-u", user]
    args += [service, "sh", "-c", cmd]
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    if check and r.returncode != 0:
        raise AssertionError(f"[{service}] {cmd}\nrc={r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run([*COMPOSE, "--profile", "agents", *args], capture_output=True, text=True, check=check)


def wait(fn, timeout: float, interval: float = 5, what: str = "condition"):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            v = fn()
            if v:
                return v
        except Exception as exc:  # noqa: BLE001 - keep polling, report the last error
            last = exc
        time.sleep(interval)
    raise AssertionError(f"timed out after {timeout}s waiting for {what}; last error: {last}")


class Api:
    def __init__(self):
        req = urllib.request.Request(API + "/security/user/authenticate", method="POST")
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{API_USER}:{API_PASS}".encode()).decode())
        with urllib.request.urlopen(req, context=_CTX, timeout=30) as r:  # noqa: S310
            self.token = json.load(r)["data"]["token"]

    def call(self, method: str, path: str, params: dict | None = None, body=None, ctype="application/json") -> dict:
        url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
        data = None
        if body is not None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)  # noqa: S310
        req.add_header("Authorization", "Bearer " + self.token)
        if data is not None:
            req.add_header("Content-Type", ctype)
        try:
            with urllib.request.urlopen(req, context=_CTX, timeout=60) as r:  # noqa: S310
                return json.load(r)
        except urllib.error.HTTPError as exc:
            raise AssertionError(f"{method} {path} -> {exc.code}: {exc.read().decode()[:500]}") from exc

    def agents(self) -> list[dict]:
        res = self.call("GET", "/agents", {"select": "id,name,status,node_name,group,version,labels", "limit": 500})
        return [a for a in res["data"]["affected_items"] if a["id"] != "000"]

    def agent(self, name: str) -> dict | None:
        return next((a for a in self.agents() if a.get("name") == name), None)


def alerts(service: str, pattern: str) -> list[dict]:
    r = sh(service, f"grep -F -- {json.dumps(pattern)} /var/ossec/logs/alerts/alerts.json || true")
    out = []
    for line in r.stdout.splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out


def wait_alert(service: str, pattern: str, rule_id: str | None = None, timeout: int = 300) -> dict:
    def find():
        for a in alerts(service, pattern):
            if rule_id is None or a.get("rule", {}).get("id") == rule_id:
                return a
        return None
    return wait(find, timeout, what=f"alert {rule_id or ''} containing {pattern!r} on {service}")


def indexer_search(query: str) -> int:
    url = INDEXER + "/wazuh-alerts-*/_search?" + urllib.parse.urlencode({"q": query, "size": 1})
    req = urllib.request.Request(url)  # noqa: S310
    req.add_header("Authorization", "Basic " + base64.b64encode(b"admin:SecretPassword").decode())
    with urllib.request.urlopen(req, context=_CTX, timeout=30) as r:  # noqa: S310
        return json.load(r)["hits"]["total"]["value"]


def create_group(name: str, conf_path: str) -> None:
    def ready():
        return Api()
    api = wait(ready, 300, what="Wazuh API")
    existing = [g["name"] for g in api.call("GET", "/groups")["data"]["affected_items"]]
    if name not in existing:
        api.call("POST", "/groups", body={"group_id": name})
    api.call("PUT", f"/groups/{name}/configuration", body=Path(conf_path).read_text(), ctype="application/xml")
    print(f"group {name} configured")


if __name__ == "__main__":
    if sys.argv[1] == "create-group":
        create_group(sys.argv[2], sys.argv[3])


def run(service: str, argv: list[str], check: bool = True, timeout: int = 300, user: str | None = None,
        stdin: str | None = None) -> subprocess.CompletedProcess:
    """docker exec with an argv list (no shell quoting)."""
    args = [*COMPOSE, "exec", "-T"]
    if user:
        args += ["-u", user]
    r = subprocess.run([*args, service, *argv], capture_output=True, text=True, timeout=timeout, input=stdin, check=False)
    if check and r.returncode != 0:
        raise AssertionError(f"[{service}] {argv}\nrc={r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


def vql(query: str, timeout: int = 120) -> list[dict]:
    r = run("velo1", ["velociraptor", "--api_config", "/velo/api.config.yaml", "query", "--format", "jsonl", query],
            timeout=timeout)
    rows = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows
