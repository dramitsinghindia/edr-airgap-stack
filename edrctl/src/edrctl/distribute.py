"""Tiered pull distribution: Global -> SMS -> relay (spec 2.2, 2.3, 2.16, 2.18, 2.22, 2.25, 2.28).

Each downstream node pulls from its upstream with rsync:

* ``--link-dest`` against the newest local bundle, so only changed files cross the link
  (rsync's delta algorithm then sends only changed blocks of those files);
* ``--compress`` and ``--bwlimit`` to respect the link cap;
* ``--partial-dir`` so an interrupted transfer resumes instead of restarting;
* transport over SSH (mutual key auth, AES-256-GCM / ChaCha20 ciphers) or a local path in tests;
* every bundle is re-verified (signature + SHA-256 of every file) before it is published.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from datetime import datetime
from datetime import time as dtime
from pathlib import Path

from . import audit
from .errors import EdrError, WindowClosed
from .repo import Repo

DEFAULT_SSH = ("ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ServerAliveInterval=30 "
               "-o Ciphers=aes256-gcm@openssh.com,chacha20-poly1305@openssh.com "
               "-o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp384 -o Compression=no")


def parse_windows(spec: str | None) -> list[tuple[dtime, dtime]]:
    """'22:00-06:00,13:00-14:00' -> list of (start, end). Empty/None/'always' means no restriction."""
    if not spec or spec.strip().lower() in ("always", "any", "*"):
        return []
    out = []
    for part in spec.split(","):
        a, b = part.strip().split("-")
        out.append((dtime.fromisoformat(a.strip()), dtime.fromisoformat(b.strip())))
    return out


def in_window(spec: str | None, now: datetime | None = None) -> bool:
    wins = parse_windows(spec)
    if not wins:
        return True
    t = (now or datetime.now().astimezone()).time()  # local wall-clock time of this node
    for start, end in wins:
        if start <= end and start <= t < end:
            return True
        if start > end and (t >= start or t < end):  # wraps midnight
            return True
    return False


def kbps_to_rsync(kbps: int | None) -> int | None:
    """rsync --bwlimit is in KiB/s."""
    if not kbps:
        return None
    return max(1, int(kbps * 1000 / 8 / 1024))


def _join(upstream: str, rel: str) -> str:
    return upstream.rstrip("/") + "/" + rel.lstrip("/")


def _rsync(src: str, dst: str, *, bwlimit_kbps=None, link_dest=None, rsh=None, timeout=120, extra=()) -> None:
    # --checksum: never trust size+mtime alone; two manifests built in the same second can collide,
    # and --link-dest would then hard-link the wrong file. Costs CPU, not bandwidth.
    cmd = ["rsync", "-a", "--checksum", "--delete", "--partial", "--partial-dir=.rsync-partial", "--delay-updates",
           "--compress", "--fuzzy", "--fuzzy", f"--timeout={timeout}", "--no-owner", "--no-group", "--safe-links", *extra]
    lim = kbps_to_rsync(bwlimit_kbps)
    if lim:
        cmd.append(f"--bwlimit={lim}")
    if link_dest:
        cmd.append(f"--link-dest={link_dest}")
    if rsh and ":" in src.split("/", 1)[0]:
        cmd += ["-e", rsh]
    cmd += [src, dst]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode not in (0, 24):  # 24 = files vanished on source, harmless here
        raise EdrError(f"rsync failed ({res.returncode}): {res.stderr.strip()[:400]}")


def sync(repo: Repo, upstream: str, channel: str = "prod", site: str | None = None, *,
         bwlimit_kbps: int | None = None, window: str | None = None, force: bool = False,
         rsh: str | None = DEFAULT_SSH, retries: int = 3, now: datetime | None = None, log=print) -> str | None:
    """Pull the bundle the upstream has on ``channel`` (or on ``site`` if set) and publish it locally."""
    if not force and not in_window(window, now):
        raise WindowClosed(f"outside transfer window {window}")
    with tempfile.TemporaryDirectory() as td:
        _rsync(_join(upstream, "channels/"), td + "/", rsh=rsh, extra=("--exclude=*.tmp",))
        ptr_file = Path(td) / ("sites/" + site + ".json" if site else channel + ".json")
        if site and not ptr_file.exists():
            ptr_file = Path(td) / f"{channel}.json"
        if not ptr_file.exists():
            log("upstream has nothing published on this channel")
            return None
        wanted = json.loads(ptr_file.read_text())["current"]
    if not wanted:
        return None
    # A region's SMS pulls its own site pointer from Global but publishes it locally as its
    # plain channel, so the relays below it simply follow that channel.
    local_channel, local_site = channel, None
    if repo.current(local_channel, local_site) == wanted:
        log(f"already at {wanted}")
        return wanted
    dest = repo.root / "bundles" / wanted
    if not dest.exists():
        base = repo.latest_bundle()
        incoming = repo.root / "bundles" / (wanted + ".incoming")
        incoming.mkdir(exist_ok=True)
        attempt = 0
        while True:
            attempt += 1
            try:
                _rsync(_join(upstream, f"bundles/{wanted}/"), str(incoming) + "/", bwlimit_kbps=bwlimit_kbps,
                       link_dest=f"../{base}" if base else None, rsh=rsh)
                break
            except EdrError as exc:
                if attempt >= retries:
                    audit.record(repo.audit_log, "sync.failed", upstream=upstream, bundle=wanted, reason=str(exc))
                    raise
                log(f"transfer interrupted ({exc}); resuming in {5 * attempt}s")
                time.sleep(5 * attempt)
        partial = incoming / ".rsync-partial"
        if partial.exists():
            shutil.rmtree(partial)
        incoming.chmod(0o755)  # served by nginx; never inherit a restrictive mode from upstream
        incoming.rename(dest)
        repo.adopt(wanted)
    repo.set_channel(local_channel, wanted, site=local_site)
    audit.record(repo.audit_log, "sync.ok", upstream=upstream, bundle=wanted, channel=channel, site=site)
    log(f"synced {wanted}")
    return wanted
