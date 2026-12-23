"""Content repository with staged channels (spec 3.8, 2.2, 2.3).

Layout (identical on the Global Console, every SMS and every relay)::

    <root>/bundles/<bundle_id>/...           verified bundles
    <root>/channels/<channel>.json           {"current": id, "history": [...]} for staging, test, prod
    <root>/channels/sites/<site>.json        per-site prod pointer (rollout site by site)
    <root>/published/<channel>  -> ../bundles/<id>/payload      served to clients (nginx / SMB)
    <root>/published/sites/<site> -> ../../bundles/<id>/payload
    <root>/audit.log                         hash-chained audit log

Promotion order is enforced: staging -> test -> prod -> site.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from . import audit, bundle
from .errors import EdrError

CHANNELS = ("staging", "test", "prod")
ORDER = {"staging": None, "test": "staging", "prod": "test"}
HISTORY = 10


class Repo:
    def __init__(self, root: os.PathLike, keyring: os.PathLike | None = None):
        self.root = Path(root)
        self.keyring = Path(keyring) if keyring else self.root / "trust" / "edr-signing.gpg"
        for d in ("bundles", "channels/sites", "published/sites"):
            (self.root / d).mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ helpers
    @property
    def audit_log(self) -> Path:
        return self.root / "audit.log"

    def _chan_file(self, channel: str, site: str | None = None) -> Path:
        if site:
            if not bundle.ID_RE.match(site):
                raise EdrError(f"bad site name {site!r}")
            return self.root / "channels" / "sites" / f"{site}.json"
        if channel not in CHANNELS:
            raise EdrError(f"unknown channel {channel!r}")
        return self.root / "channels" / f"{channel}.json"

    def pointer(self, channel: str, site: str | None = None) -> dict:
        f = self._chan_file(channel, site)
        if not f.exists():
            return {"current": None, "history": []}
        return json.loads(f.read_text())

    def current(self, channel: str, site: str | None = None) -> str | None:
        return self.pointer(channel, site)["current"]

    def _write_pointer(self, channel: str, ptr: dict, site: str | None = None) -> None:
        f = self._chan_file(channel, site)
        tmp = f.with_suffix(".tmp")
        tmp.write_text(json.dumps(ptr, indent=2) + "\n")
        os.replace(tmp, f)
        self._publish(channel, ptr["current"], site)

    def _publish(self, channel: str, bundle_id: str | None, site: str | None) -> None:
        link = self.root / "published" / ("sites/" + site if site else channel)
        tmp = link.with_name(link.name + ".new")
        if tmp.is_symlink() or tmp.exists():
            tmp.unlink()
        if bundle_id is None:
            if link.is_symlink():
                link.unlink()
            return
        rel = os.path.relpath(self.root / "bundles" / bundle_id / bundle.PAYLOAD, link.parent)
        os.symlink(rel, tmp)
        os.replace(tmp, link)

    def bundles(self) -> list[str]:
        return sorted(p.name for p in (self.root / "bundles").iterdir()
                      if p.is_dir() and (p / bundle.MANIFEST).exists())

    def latest_bundle(self) -> str | None:
        b = self.bundles()
        return b[-1] if b else None

    # ------------------------------------------------------------------ operations
    def import_archive(self, archive: os.PathLike) -> str:
        """Verify and import a full or delta archive into the staging channel."""
        import tarfile
        try:
            with tarfile.open(archive, "r:*") as tar:
                m = json.load(tar.extractfile(bundle.MANIFEST))
            base_dir = None
            if m.get("base") and (self.root / "bundles" / m["base"]).exists():
                base_dir = self.root / "bundles" / m["base"]
            path, manifest = bundle.unpack(Path(archive), self.root / "bundles", self.keyring, base_dir)
        except Exception as exc:
            audit.record(self.audit_log, "import.rejected", archive=str(archive), reason=str(exc)[:300])
            raise
        self.set_channel("staging", manifest["bundle_id"], _audit=False)
        audit.record(self.audit_log, "import.ok", bundle=manifest["bundle_id"],
                     files=len(manifest["files"]), base=manifest.get("base"))
        return path.name

    def adopt(self, bundle_id: str) -> None:
        """Verify a bundle that arrived by rsync (SMS / relay tiers)."""
        try:
            bundle.verify(self.root / "bundles" / bundle_id, self.keyring)
        except Exception as exc:
            audit.record(self.audit_log, "adopt.rejected", bundle=bundle_id, reason=str(exc))
            quarantine = self.root / "rejected" / bundle_id
            quarantine.parent.mkdir(exist_ok=True)
            if quarantine.exists():
                shutil.rmtree(quarantine)
            shutil.move(str(self.root / "bundles" / bundle_id), quarantine)
            raise
        audit.record(self.audit_log, "adopt.ok", bundle=bundle_id)

    def set_channel(self, channel: str, bundle_id: str, site: str | None = None, _audit: bool = True) -> None:
        if not (self.root / "bundles" / bundle_id / bundle.MANIFEST).exists():
            raise EdrError(f"bundle {bundle_id} is not in this repository")
        ptr = self.pointer(channel, site)
        if ptr["current"] == bundle_id:
            return
        if ptr["current"]:
            ptr["history"] = ([ptr["current"]] + ptr["history"])[:HISTORY]
        ptr["current"] = bundle_id
        self._write_pointer(channel, ptr, site)
        if _audit:
            audit.record(self.audit_log, "channel.set", channel=channel, site=site, bundle=bundle_id)

    def promote(self, bundle_id: str, channel: str, site: str | None = None) -> None:
        """staging->test->prod, then prod->site. A bundle must pass each earlier stage."""
        if site:
            if self.current("prod") != bundle_id and bundle_id not in self.pointer("prod")["history"]:
                raise EdrError(f"{bundle_id} must be in prod before it is rolled out to site {site}")
            self.set_channel("prod", bundle_id, site=site)
            return
        prev = ORDER.get(channel)
        if channel not in ORDER:
            raise EdrError(f"unknown channel {channel!r}")
        if prev and self.current(prev) != bundle_id:
            raise EdrError(f"{bundle_id} is not the current {prev} bundle; promote it to {prev} first")
        self.set_channel(channel, bundle_id)

    def rollback(self, channel: str, site: str | None = None) -> str:
        ptr = self.pointer(channel, site)
        if not ptr["history"]:
            raise EdrError("no previous version to roll back to")
        target = ptr["history"].pop(0)
        bad = ptr["current"]
        ptr["current"] = target
        self._write_pointer(channel, ptr, site)
        audit.record(self.audit_log, "channel.rollback", channel=channel, site=site, from_bundle=bad, to=target)
        return target

    def referenced(self) -> set:
        refs = set()
        files = list((self.root / "channels").glob("*.json")) + list((self.root / "channels" / "sites").glob("*.json"))
        for f in files:
            p = json.loads(f.read_text())
            refs.update(x for x in [p["current"], *p["history"]] if x)
        return refs

    def gc(self, keep: int = 3) -> list[str]:
        """Remove bundles no channel references, keeping the newest ``keep`` as delta bases."""
        refs = self.referenced()
        all_b = self.bundles()
        protect = set(all_b[-keep:]) | refs
        removed = [b for b in all_b if b not in protect]
        for b in removed:
            shutil.rmtree(self.root / "bundles" / b)
        if removed:
            audit.record(self.audit_log, "gc", removed=removed)
        return removed

    def status(self) -> dict:
        out = {"bundles": self.bundles(), "channels": {}, "sites": {}}
        for c in CHANNELS:
            out["channels"][c] = self.current(c)
        for f in sorted((self.root / "channels" / "sites").glob("*.json")):
            out["sites"][f.stem] = json.loads(f.read_text())["current"]
        return out
