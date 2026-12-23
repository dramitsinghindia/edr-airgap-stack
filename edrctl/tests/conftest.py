import os
import shutil
import subprocess
from pathlib import Path

import pytest


def _gpg(home, *args, input=None):
    return subprocess.run(["gpg", "--homedir", str(home), "--batch", *args], input=input,
                          capture_output=True, text=True, check=True)


def _make_key(base: Path, name: str):
    home = base / f"gnupg-{name}"
    home.mkdir(mode=0o700)
    _gpg(home, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
         f"EDR {name} <{name}@edr.invalid>", "ed25519", "sign", "1d")
    fpr = [ln.split(":")[9] for ln in _gpg(home, "--with-colons", "--list-secret-keys").stdout.splitlines()
           if ln.startswith("fpr")][0]
    keyring = base / f"{name}.gpg"
    keyring.write_bytes(subprocess.run(["gpg", "--homedir", str(home), "--export", fpr],
                                       capture_output=True, check=True).stdout)
    return {"home": str(home), "fpr": fpr, "keyring": keyring}


@pytest.fixture(scope="session")
def keys(tmp_path_factory):
    if not shutil.which("gpg") or not shutil.which("gpgv"):
        pytest.skip("gnupg not installed")
    base = tmp_path_factory.mktemp("keys")
    return {"good": _make_key(base, "signer"), "evil": _make_key(base, "attacker")}


@pytest.fixture
def src_files(tmp_path):
    d = tmp_path / "src"
    (d / "clamav").mkdir(parents=True)
    (d / "clamav" / "main.cvd").write_bytes(os.urandom(4096))
    (d / "clamav" / "daily.cvd").write_bytes(os.urandom(2048))
    (d / "wazuh").mkdir()
    (d / "wazuh" / "cti-snapshot.zip").write_bytes(os.urandom(8192))
    return d


def sources_for(d: Path) -> dict:
    return {"sources": [
        {"type": "file", "component": "clamav", "path": str(d / "clamav" / "*.cvd"), "version": "1.4.7"},
        {"type": "file", "component": "wazuh-cti", "path": str(d / "wazuh" / "cti-snapshot.zip"), "version": "4.14.12"},
    ]}
