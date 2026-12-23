"""Signed offline update chain: staging -> Global -> SMS -> relay -> endpoint (spec 3.3-3.8, 2.2, 2.3, 2.28)."""
import hashlib
import os
import subprocess
from pathlib import Path

import yaml
from lab import STATE, compose, run, sh

KEYRING = "/srv/edr-repo/trust/edr-signing.gpg"


def _build(tmp: Path, bid: str, payload: bytes) -> Path:
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "defs.bin").write_bytes(payload)
    (src / "static.bin").write_bytes(b"unchanged" * 1000)
    sources = {"sources": [{"type": "file", "component": "lab-defs", "path": str(src / "*.bin"), "version": bid}]}
    (tmp / "sources.yml").write_text(yaml.safe_dump(sources))
    fpr = subprocess.run(["gpg", "--homedir", str(STATE / "gnupg"), "--with-colons", "--list-secret-keys"],
                         capture_output=True, text=True, check=True).stdout
    key = [ln.split(":")[9] for ln in fpr.splitlines() if ln.startswith("fpr")][0]
    subprocess.run(["edrctl", "bundle", "build", "--sources", str(tmp / "sources.yml"), "--out", str(tmp / "out"),
                    "--key", key, "--gnupg-home", str(STATE / "gnupg"), "--id", bid], check=True, capture_output=True)
    return tmp / "out" / f"{bid}.full.tar.xz"


def _import(archive: Path, bid: str):
    compose("cp", str(archive), f"global-repo:/tmp/{bid}.tar.xz")
    edr = ["edrctl"]
    run("global-repo", [*edr, "repo", "import", "--root", "/srv/edr-repo", f"/tmp/{bid}.tar.xz"], user="edr")
    for ch in ("test", "prod"):
        run("global-repo", [*edr, "repo", "promote", bid, "--channel", ch, "--root", "/srv/edr-repo"], user="edr")
    run("global-repo", [*edr, "repo", "promote", bid, "--channel", "prod", "--site", "sms1", "--root", "/srv/edr-repo"], user="edr")


def _sync(service, upstream, *extra):
    return run(service, ["edrctl", "sync", "--root", "/srv/edr-repo", "--upstream", upstream, *extra], user="edr", check=False,
               timeout=900)


def test_full_chain_and_relay_rejects_tampering(tmp_path):
    payload = os.urandom(20000)
    _import(_build(tmp_path / "b1", "edr-lab-1", payload), "edr-lab-1")
    r = _sync("sms1-repo", "edr@global-repo:/srv/edr-repo", "--site", "sms1")
    assert r.returncode == 0 and "edr-lab-1" in r.stdout, r.stdout + r.stderr
    r = _sync("relay1", "edr@sms1-repo:/srv/edr-repo", "--bwlimit-kbps", "32")
    assert r.returncode == 0 and "edr-lab-1" in r.stdout, r.stdout + r.stderr
    # an endpoint fetches the content from its relay over the LAN
    got = sh("agent1", "curl -fsS http://10.30.0.10:8080/lab-defs/defs.bin | sha256sum").stdout.split()[0]
    assert got == hashlib.sha256(payload).hexdigest()
    # second bundle: one file changes; it is tampered with on the SMS tier
    _import(_build(tmp_path / "b2", "edr-lab-2", os.urandom(20000)), "edr-lab-2")
    assert _sync("sms1-repo", "edr@global-repo:/srv/edr-repo", "--site", "sms1").returncode == 0
    sh("sms1-repo", "echo trojan > /srv/edr-repo/bundles/edr-lab-2/payload/lab-defs/defs.bin")
    r = _sync("relay1", "edr@sms1-repo:/srv/edr-repo", "--bwlimit-kbps", "32")
    assert r.returncode == 2 and "hash mismatch" in r.stderr, r.stdout + r.stderr
    status = run("relay1", ["edrctl", "repo", "status", "--root", "/srv/edr-repo"]).stdout
    assert '"prod": "edr-lab-1"' in status, status
    audit = run("relay1", ["edrctl", "audit", "verify", "/srv/edr-repo/audit.log"]).stdout
    assert "chain intact" in audit
    log = sh("relay1", "cat /srv/edr-repo/audit.log").stdout
    assert "adopt.rejected" in log


def test_unchanged_files_not_resent(tmp_path):
    # edr-lab-1 and edr-lab-2 share static.bin; on the SMS it must be a hard link, not a second copy
    out = sh("sms1-repo", "stat -c %i /srv/edr-repo/bundles/edr-lab-1/payload/lab-defs/static.bin "
                          "/srv/edr-repo/bundles/edr-lab-2/payload/lab-defs/static.bin").stdout.split()
    assert len(out) == 2 and out[0] == out[1], out
