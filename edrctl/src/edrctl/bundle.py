"""Offline update bundles: build, sign, verify, pack, delta (spec 3.3-3.6, 2.18, 2.28).

Layout of a bundle directory::

    <bundle>/manifest.json        # signed; lists every payload file with SHA-256 and size
    <bundle>/manifest.json.asc    # detached OpenPGP signature over manifest.json
    <bundle>/payload/<component>/... # the content

A *delta* archive carries the full signed manifest of the new bundle but only the payload
files that changed since a base bundle. It is rebuilt on import by hard-linking the
unchanged files from the base, then verified exactly like a full bundle.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import crypto
from .errors import EdrError, VerificationError

SCHEMA = 1
MANIFEST = "manifest.json"
PAYLOAD = "payload"
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


# --------------------------------------------------------------------------- build

def new_bundle_id(now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return "edr-" + now.strftime("%Y%m%d-%H%M%S")


def _download(url: str, dest: Path, timeout: int = 300) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    if not url.lower().startswith(("https://", "http://")):
        raise EdrError(f"only http(s) sources are allowed: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "edrctl-staging/1.0"})  # noqa: S310 - scheme checked above
    with urllib.request.urlopen(req, timeout=timeout) as r, open(tmp, "wb") as f:  # noqa: S310
        shutil.copyfileobj(r, f, crypto.CHUNK)
    tmp.replace(dest)


def fetch_sources(sources: dict, payload: Path, log=print) -> dict:
    """Fetch every source described in ``sources`` into ``payload``. Returns component metadata.

    Source item fields:
      type: http | file | command
      component: payload sub-directory
      url / path / run: what to fetch
      dest: file name inside the component directory (http)
      sha256: pinned hash (optional, checked when given)
      upstream_sig: URL of an upstream detached signature, verified with upstream_keyring
    """
    meta: dict = {}
    for item in sources.get("sources", []):
        comp = item["component"]
        if not ID_RE.match(comp):
            raise EdrError(f"bad component name {comp!r}")
        cdir = payload / comp
        cdir.mkdir(parents=True, exist_ok=True)
        kind = item.get("type", "http")
        if kind == "http":
            dest = cdir / item.get("dest", Path(item["url"]).name)
            log(f"fetch {item['url']} -> {dest.relative_to(payload)}")
            _download(item["url"], dest)
            if item.get("upstream_sig"):
                _download(item["upstream_sig"], Path(str(dest) + ".asc"))
                crypto.verify_detached(dest, Path(item["upstream_keyring"]))
                Path(str(dest) + ".asc").unlink()
        elif kind == "file":
            src = Path(item["path"]).expanduser()
            files = sorted(src.parent.glob(src.name)) if any(c in src.name for c in "*?[") else [src]
            if not files or not all(f.exists() for f in files):
                raise EdrError(f"source file(s) not found: {src}")
            for f in files:
                if f.is_dir():
                    shutil.copytree(f, cdir / f.name, dirs_exist_ok=True)
                else:
                    shutil.copy2(f, cdir / f.name)
            dest = cdir / files[0].name
        elif kind == "command":
            log(f"run [{comp}] {item['run']}")
            env = dict(os.environ, EDR_COMPONENT_DIR=str(cdir))
            res = subprocess.run(item["run"], shell=True, env=env, capture_output=True, text=True, check=False)  # noqa: S602 - operator-authored
            if res.returncode != 0:
                raise EdrError(f"command for {comp} failed: {res.stderr.strip()[:500]}")
            dest = None
        else:
            raise EdrError(f"unknown source type {kind!r}")
        if item.get("sha256") and dest is not None:
            got = crypto.sha256_file(dest)
            if got != item["sha256"].lower():
                raise VerificationError(f"{dest.name}: sha256 {got} does not match pinned {item['sha256']}")
        meta.setdefault(comp, {"version": str(item.get("version", "unversioned")), "sources": []})
        meta[comp]["sources"].append(item.get("url") or item.get("path") or item.get("run"))
    return meta


def list_payload(bundle: Path) -> dict:
    files = {}
    root = bundle / PAYLOAD
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise VerificationError(f"symlink not allowed in payload: {p.relative_to(bundle)}")
        if p.is_file():
            rel = p.relative_to(bundle).as_posix()
            files[rel] = {"sha256": crypto.sha256_file(p), "size": p.stat().st_size}
    return files


def content_mtime(sha256: str) -> int:
    """A modification time derived from the content (2001-2009).

    Vendor files are downloaded again for every bundle, so identical content would otherwise get a new
    mtime each day: rsync --link-dest then refuses to hard-link it against the previous bundle (more WAN
    use and disk). A fixed mtime for all files would make nginx ETags collide; a content-derived one
    gives identical files identical times and different files different ones.
    """
    return 1_000_000_000 + int(sha256[:7], 16)


def _normalise_mtimes(bundle: Path, files: dict) -> dict:
    for rel, info in files.items():
        t = content_mtime(info["sha256"])
        os.utime(bundle / rel, (t, t))
    return files


def write_manifest(bundle: Path, bundle_id: str, components: dict, base: str | None = None) -> dict:
    if not ID_RE.match(bundle_id):
        raise EdrError(f"bad bundle id {bundle_id!r}")
    manifest = {
        "schema": SCHEMA,
        "bundle_id": bundle_id,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "base": base,
        "components": components,
        "files": _normalise_mtimes(bundle, list_payload(bundle)),
    }
    (bundle / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def build(sources: dict, out_dir: Path, key_id: str, gnupg_home: str | None = None,
          passphrase_file: str | None = None, bundle_id: str | None = None, base: str | None = None,
          log=print) -> Path:
    bundle_id = bundle_id or new_bundle_id()
    bundle = Path(out_dir) / bundle_id
    if bundle.exists():
        raise EdrError(f"{bundle} already exists")
    (bundle / PAYLOAD).mkdir(parents=True)
    components = fetch_sources(sources, bundle / PAYLOAD, log=log)
    write_manifest(bundle, bundle_id, components, base=base)
    crypto.sign_detached(bundle / MANIFEST, key_id, gnupg_home, passphrase_file)
    log(f"built and signed {bundle}")
    return bundle


# --------------------------------------------------------------------------- verify

def load_manifest(bundle: Path) -> dict:
    try:
        m = json.loads((bundle / MANIFEST).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise VerificationError(f"cannot read manifest in {bundle}") from exc
    if m.get("schema") != SCHEMA or not ID_RE.match(str(m.get("bundle_id", ""))):
        raise VerificationError("unsupported or malformed manifest")
    return m


def _safe_rel(rel: str) -> str:
    p = PurePosixPath(rel)
    if p.is_absolute() or ".." in p.parts or not p.parts or p.parts[0] != PAYLOAD:
        raise VerificationError(f"unsafe path in manifest: {rel!r}")
    return rel


def verify(bundle: Path, keyring: Path) -> dict:
    """Verify signature, then every file hash, and reject unlisted files."""
    bundle = Path(bundle)
    crypto.verify_detached(bundle / MANIFEST, keyring)
    m = load_manifest(bundle)
    listed = set()
    for rel, info in m["files"].items():
        _safe_rel(rel)
        p = bundle / rel
        if not p.is_file() or p.is_symlink():
            raise VerificationError(f"missing file {rel}")
        if p.stat().st_size != info["size"] or crypto.sha256_file(p) != info["sha256"]:
            raise VerificationError(f"hash mismatch {rel}")
        listed.add(rel)
    extra = set(list_payload(bundle)) - listed
    if extra:
        raise VerificationError(f"unlisted files in payload: {sorted(extra)[:5]}")
    return m


# --------------------------------------------------------------------------- pack / delta

def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    dest = dest.resolve()
    for member in tar.getmembers():
        name = PurePosixPath(member.name)
        if name.is_absolute() or ".." in name.parts:
            raise VerificationError(f"unsafe archive member {member.name!r}")
        if not (member.isfile() or member.isdir()):
            raise VerificationError(f"archive member type not allowed: {member.name!r}")
        target = (dest / member.name).resolve()
        if dest not in target.parents and target != dest:
            raise VerificationError(f"archive member escapes destination: {member.name!r}")
    for member in tar.getmembers():
        if member.isdir():
            (dest / member.name).mkdir(parents=True, exist_ok=True)
        else:
            (dest / member.name).parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src, open(dest / member.name, "wb") as out:
                shutil.copyfileobj(src, out, crypto.CHUNK)
            os.utime(dest / member.name, (member.mtime, member.mtime))  # keeps rsync --link-dest effective


def pack(bundle: Path, out: Path, only: set | None = None) -> Path:
    """Write ``bundle`` to a .tar.xz. With ``only``, include just those payload paths (delta)."""
    bundle = Path(bundle)
    out = Path(out)
    with tarfile.open(out, "w:xz", preset=6) as tar:
        for name in (MANIFEST, MANIFEST + ".asc"):
            tar.add(bundle / name, arcname=name, recursive=False)
        for rel in sorted(load_manifest(bundle)["files"]):
            if only is None or rel in only:
                tar.add(bundle / rel, arcname=rel, recursive=False)
    return out


def changed_files(new: dict, base: dict) -> set:
    return {rel for rel, info in new["files"].items()
            if base["files"].get(rel, {}).get("sha256") != info["sha256"]}


def make_delta(new_bundle: Path, base_manifest: dict, out: Path) -> tuple[Path, int, int]:
    new = load_manifest(Path(new_bundle))
    only = changed_files(new, base_manifest)
    if new.get("base") not in (None, base_manifest["bundle_id"]):
        raise EdrError("bundle was built against a different base")
    pack(new_bundle, out, only=only)
    return out, len(only), len(new["files"])


def unpack(archive: Path, dest_parent: Path, keyring: Path, base_dir: Path | None = None) -> tuple[Path, dict]:
    """Extract a full or delta archive into ``dest_parent/<bundle_id>`` and verify it.

    For a delta, unchanged files are hard-linked (or copied) from ``base_dir``.
    Nothing is left behind on failure.
    """
    dest_parent = Path(dest_parent)
    dest_parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=".import-", dir=dest_parent))
    try:
        with tarfile.open(archive, "r:*") as tar:
            _safe_extract(tar, tmp)
        crypto.verify_detached(tmp / MANIFEST, keyring)
        m = load_manifest(tmp)
        missing = [rel for rel in m["files"] if not (tmp / _safe_rel(rel)).exists()]
        if missing:
            if base_dir is None:
                raise VerificationError(f"delta archive needs a base bundle; {len(missing)} files missing")
            base_m = load_manifest(Path(base_dir))
            for rel in missing:
                if base_m["files"].get(rel, {}).get("sha256") != m["files"][rel]["sha256"]:
                    raise VerificationError(f"base bundle lacks unchanged file {rel}")
                target = tmp / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.link(Path(base_dir) / rel, target)
                except OSError:
                    shutil.copy2(Path(base_dir) / rel, target)
        verify(tmp, keyring)
        final = dest_parent / m["bundle_id"]
        if final.exists():
            raise EdrError(f"bundle {m['bundle_id']} already imported")
        # mkdtemp creates 0700; published content must be readable by the web server (nginx on relays)
        tmp.chmod(0o755)
        tmp.rename(final)
        return final, m
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
