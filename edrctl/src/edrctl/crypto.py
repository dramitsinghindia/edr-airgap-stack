"""Hashing and detached OpenPGP signatures.

GnuPG is used because it is available on every supported Linux distribution and on the
staging machine. Verification uses ``gpgv`` against a pinned keyring file, so the
system keyring of an import host can never vouch for a bundle.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

from .errors import EdrError, VerificationError

CHUNK = 1024 * 1024


def sha256_file(path: os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def _gpg_bin(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise EdrError(f"{name} not found in PATH")
    return found


def sign_detached(path: Path, key_id: str, gnupg_home: str | None = None, passphrase_file: str | None = None) -> Path:
    """Create an ASCII-armoured detached signature ``<path>.asc``."""
    sig = Path(str(path) + ".asc")
    cmd = [_gpg_bin("gpg"), "--batch", "--yes", "--armor", "--detach-sign", "--local-user", key_id, "--output", str(sig)]
    if gnupg_home:
        cmd[1:1] = ["--homedir", gnupg_home]
    if passphrase_file:
        cmd += ["--pinentry-mode", "loopback", "--passphrase-file", passphrase_file]
    cmd.append(str(path))
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise EdrError(f"signing failed: {res.stderr.strip()}")
    return sig


def verify_detached(path: Path, keyring: Path) -> str:
    """Verify ``<path>.asc`` with gpgv against ``keyring``. Returns the signer fingerprint line."""
    sig = Path(str(path) + ".asc")
    if not sig.is_file():
        raise VerificationError(f"missing signature {sig.name}")
    if not Path(keyring).is_file():
        raise VerificationError(f"trusted keyring not found: {keyring}")
    res = subprocess.run(
        [_gpg_bin("gpgv"), "--keyring", str(Path(keyring).resolve()), "--status-fd", "1", str(sig), str(path)],
        capture_output=True, text=True, check=False,
    )
    if res.returncode != 0 or "[GNUPG:] VALIDSIG" not in res.stdout:
        raise VerificationError(f"bad or untrusted signature on {Path(path).name}")
    for line in res.stdout.splitlines():
        if line.startswith("[GNUPG:] VALIDSIG"):
            return line.split()[2]
    return "unknown"
