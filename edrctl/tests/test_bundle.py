import io
import json
import os
import tarfile

import pytest

from conftest import sources_for
from edrctl import bundle
from edrctl.errors import EdrError, VerificationError


def build(tmp_path, keys, src, bid, base=None):
    return bundle.build(sources_for(src), tmp_path / "out", keys["good"]["fpr"], keys["good"]["home"],
                        bundle_id=bid, base=base, log=lambda *_: None)


def test_build_and_verify(tmp_path, keys, src_files):
    b = build(tmp_path, keys, src_files, "edr-1")
    m = bundle.verify(b, keys["good"]["keyring"])
    assert m["bundle_id"] == "edr-1"
    assert set(m["components"]) == {"clamav", "wazuh-cti"}
    assert len(m["files"]) == 3


def test_tampered_file_rejected(tmp_path, keys, src_files):
    b = build(tmp_path, keys, src_files, "edr-1")
    (b / "payload/clamav/main.cvd").write_bytes(b"evil")
    with pytest.raises(VerificationError, match="hash mismatch"):
        bundle.verify(b, keys["good"]["keyring"])


def test_extra_file_rejected(tmp_path, keys, src_files):
    b = build(tmp_path, keys, src_files, "edr-1")
    (b / "payload/clamav/implant.exe").write_bytes(b"MZ")
    with pytest.raises(VerificationError, match="unlisted"):
        bundle.verify(b, keys["good"]["keyring"])


def test_edited_manifest_rejected(tmp_path, keys, src_files):
    b = build(tmp_path, keys, src_files, "edr-1")
    m = json.loads((b / "manifest.json").read_text())
    m["components"]["clamav"]["version"] = "9.9"
    (b / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(VerificationError, match="signature"):
        bundle.verify(b, keys["good"]["keyring"])


def test_untrusted_signer_rejected(tmp_path, keys, src_files):
    b = bundle.build(sources_for(src_files), tmp_path / "out", keys["evil"]["fpr"], keys["evil"]["home"],
                     bundle_id="edr-x", log=lambda *_: None)
    with pytest.raises(VerificationError, match="signature"):
        bundle.verify(b, keys["good"]["keyring"])


def test_pinned_hash_mismatch(tmp_path, keys, src_files):
    s = sources_for(src_files)
    s["sources"][1]["sha256"] = "0" * 64
    with pytest.raises(VerificationError, match="does not match pinned"):
        bundle.build(s, tmp_path / "out", keys["good"]["fpr"], keys["good"]["home"], bundle_id="e", log=lambda *_: None)


def test_unknown_url_scheme_refused(tmp_path, keys):
    s = {"sources": [{"type": "http", "component": "x", "url": "file:///etc/passwd"}]}
    with pytest.raises(EdrError, match="only http"):
        bundle.build(s, tmp_path / "out", keys["good"]["fpr"], keys["good"]["home"], bundle_id="e", log=lambda *_: None)


def test_pack_unpack_roundtrip(tmp_path, keys, src_files):
    b = build(tmp_path, keys, src_files, "edr-1")
    arc = bundle.pack(b, tmp_path / "b.tar.xz")
    path, m = bundle.unpack(arc, tmp_path / "repo", keys["good"]["keyring"])
    assert path.name == "edr-1" and len(m["files"]) == 3


def test_malicious_archive_members(tmp_path, keys):
    arc = tmp_path / "bad.tar"
    with tarfile.open(arc, "w") as tar:
        info = tarfile.TarInfo("../../etc/cron.d/x")
        data = b"* * * * * root id"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(VerificationError, match="unsafe"):
        bundle.unpack(arc, tmp_path / "repo", keys["good"]["keyring"])
    assert not any((tmp_path / "repo").iterdir())


def test_symlink_member_rejected(tmp_path, keys):
    arc = tmp_path / "bad.tar"
    with tarfile.open(arc, "w") as tar:
        info = tarfile.TarInfo("payload/x")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/shadow"
        tar.addfile(info)
    with pytest.raises(VerificationError, match="not allowed"):
        bundle.unpack(arc, tmp_path / "repo", keys["good"]["keyring"])


def test_delta_only_carries_changes_and_rebuilds(tmp_path, keys, src_files):
    b1 = build(tmp_path, keys, src_files, "edr-1")
    repo_dir = tmp_path / "repo"
    bundle.unpack(bundle.pack(b1, tmp_path / "b1.tar.xz"), repo_dir, keys["good"]["keyring"])
    (src_files / "clamav" / "daily.cvd").write_bytes(os.urandom(2048))  # one changed file
    b2 = build(tmp_path, keys, src_files, "edr-2", base="edr-1")
    delta, n, total = bundle.make_delta(b2, bundle.load_manifest(b1), tmp_path / "d.tar.xz")
    assert (n, total) == (1, 3)
    full_size = bundle.pack(b2, tmp_path / "b2.tar.xz").stat().st_size
    assert delta.stat().st_size < full_size
    path, m = bundle.unpack(delta, repo_dir, keys["good"]["keyring"], base_dir=repo_dir / "edr-1")
    assert m["bundle_id"] == "edr-2"
    bundle.verify(path, keys["good"]["keyring"])
    # unchanged files are hard links, not copies
    assert os.stat(path / "payload/clamav/main.cvd").st_ino == os.stat(repo_dir / "edr-1/payload/clamav/main.cvd").st_ino


def test_delta_without_base_rejected(tmp_path, keys, src_files):
    b1 = build(tmp_path, keys, src_files, "edr-1")
    (src_files / "clamav" / "daily.cvd").write_bytes(b"changed")
    b2 = build(tmp_path, keys, src_files, "edr-2", base="edr-1")
    delta, *_ = bundle.make_delta(b2, bundle.load_manifest(b1), tmp_path / "d.tar.xz")
    with pytest.raises(VerificationError, match="needs a base"):
        bundle.unpack(delta, tmp_path / "repo", keys["good"]["keyring"])
