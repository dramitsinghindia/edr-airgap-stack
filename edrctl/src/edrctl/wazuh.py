"""Wazuh manager API client and fleet reports (spec 3.10, 4.8, 4.12, 8.6)."""
from __future__ import annotations

import base64
import csv
import json
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .errors import EdrError


def _vtuple(v: str) -> tuple:
    v = (v or "").lower().replace("wazuh", "").strip().lstrip("v")
    parts = []
    for p in v.split("."):
        num = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts)


class WazuhAPI:
    def __init__(self, url: str, user: str, password: str, ca_file: str | None = None, timeout: int = 30):
        if not url.lower().startswith("https://"):
            raise EdrError("the Wazuh API must be reached over https://")
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        self.token = self._auth(user, password)

    def _open(self, req):
        try:
            return urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx)  # noqa: S310
        except Exception as exc:  # urllib raises several types
            raise EdrError(f"Wazuh API request failed: {exc}") from exc

    def _auth(self, user, password) -> str:
        req = urllib.request.Request(self.url + "/security/user/authenticate", method="POST")  # noqa: S310 - https enforced
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())
        with self._open(req) as r:
            return json.load(r)["data"]["token"]

    def request(self, method: str, path: str, params: dict | None = None, body: dict | None = None) -> dict:
        q = "?" + urllib.parse.urlencode(params) if params else ""
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path + q, data=data, method=method)  # noqa: S310 - https enforced
        req.add_header("Authorization", "Bearer " + self.token)
        if data:
            req.add_header("Content-Type", "application/json")
        with self._open(req) as r:
            return json.load(r)

    def agents(self) -> list[dict]:
        items, offset = [], 0
        while True:
            res = self.request("GET", "/agents", {
                "select": "id,name,ip,version,status,lastKeepAlive,group,os.name,os.platform,node_name",
                "limit": 500, "offset": offset})
            batch = res["data"]["affected_items"]
            items += batch
            offset += len(batch)
            if not batch or offset >= res["data"]["total_affected_items"]:
                return [a for a in items if a.get("id") != "000"]


def fleet_report(agents: list[dict], target_version: str, stale_days: int, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    out = {"total": len(agents), "by_status": {}, "outdated": [], "stale": [], "by_node": {}}
    for a in agents:
        out["by_status"][a.get("status", "unknown")] = out["by_status"].get(a.get("status", "unknown"), 0) + 1
        node = a.get("node_name", "unknown")
        out["by_node"][node] = out["by_node"].get(node, 0) + 1
        if _vtuple(a.get("version", "")) < _vtuple(target_version):
            out["outdated"].append({"id": a["id"], "name": a.get("name"), "version": a.get("version")})
        ka = a.get("lastKeepAlive")
        if ka and not ka.startswith("9999"):
            seen = datetime.fromisoformat(ka.replace("Z", "+00:00"))
            if (now - seen).days >= stale_days:
                out["stale"].append({"id": a["id"], "name": a.get("name"), "last_seen": ka})
    return out


def unmanaged(agents: list[dict], inventory_csv: str) -> list[dict]:
    """Assets in an AD / CMDB / scan export (columns: name[,ip]) that have no Wazuh agent."""
    names = {(a.get("name") or "").lower() for a in agents}
    ips = {a.get("ip") for a in agents}
    missing = []
    with open(inventory_csv, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            name = (row.get("name") or row.get("Name") or row.get("DNSHostName") or "").split(".")[0].lower()
            ip = row.get("ip") or row.get("IPv4Address")
            if name and name not in names and (not ip or ip not in ips):
                missing.append({"name": name, "ip": ip})
    return missing
