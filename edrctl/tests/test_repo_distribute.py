import os
import shutil
import time
from datetime import datetime

import pytest

from conftest import sources_for
from edrctl import audit, bundle, distribute
from edrctl.errors import EdrError, VerificationError, WindowClosed
from edrctl.repo import Repo

needs_rsync = pytest.mark.skipif(not shutil.which("rsync"), reason="rsync not installed")


def mkrepo(tmp_path, name, keys):
    return Repo(tmp_path / name, keys["good"]["keyring"])


def make_archive(tmp_path, keys, src, bid, base=None):
    b = bundle.build(sources_for(src), tmp_path / "out", keys["good"]["fpr"], keys["good"]["home"],
                     bundle_id=bid, base=base, log=lambda *_: None)
    return bundle.pack(b, tmp_path / f"{bid}.tar.xz")


def test_import_promote_rollback(tmp_path, keys, src_files):
    g = mkrepo(tmp_path, "global", keys)
    g.import_archive(make_archive(tmp_path, keys, src_files, "edr-1"))
    assert g.current("staging") == "edr-1"
    with pytest.raises(EdrError, match="promote it to test first"):
        g.promote("edr-1", "prod")
    with pytest.raises(EdrError, match="must be in prod"):
        g.promote("edr-1", "prod", site="sms1")
    g.promote("edr-1", "test")
    g.promote("edr-1", "prod")
    g.promote("edr-1", "prod", site="sms1")
    pub = g.root / "published" / "prod"
    assert pub.is_symlink() and (pub / "clamav" / "main.cvd").exists()
    (src_files / "clamav" / "daily.cvd").write_bytes(os.urandom(100))
    g.import_archive(make_archive(tmp_path, keys, src_files, "edr-2"))
    g.promote("edr-2", "test")
    g.promote("edr-2", "prod")
    assert os.readlink(pub).endswith("edr-2/payload")
    assert g.rollback("prod") == "edr-1"
    assert os.readlink(pub).endswith("edr-1/payload")
    assert audit.verify(g.audit_log) >= 6


def test_rejected_import_is_audited(tmp_path, keys, src_files):
    g = mkrepo(tmp_path, "global", keys)
    arc = make_archive(tmp_path, keys, src_files, "edr-1")
    data = bytearray(arc.read_bytes())
    data[len(data) // 2] ^= 0xFF  # corrupt the archive
    arc.write_bytes(bytes(data))
    with pytest.raises(Exception):  # noqa: B017 - corrupt xz or verification error, both must abort
        g.import_archive(arc)
    assert g.bundles() == []
    assert "import.rejected" in g.audit_log.read_text()


def test_gc_keeps_referenced(tmp_path, keys, src_files):
    g = mkrepo(tmp_path, "global", keys)
    for i in range(1, 6):
        (src_files / "clamav" / "daily.cvd").write_bytes(os.urandom(64))
        g.import_archive(make_archive(tmp_path, keys, src_files, f"edr-{i}"))
    g.promote("edr-5", "test")
    removed = g.gc(keep=2)
    assert "edr-5" in g.bundles() and "edr-4" in g.bundles()
    assert set(removed) <= {"edr-1", "edr-2", "edr-3"}


@needs_rsync
def test_three_tier_sync_site_by_site(tmp_path, keys, src_files):
    g, sms1, sms2 = (mkrepo(tmp_path, n, keys) for n in ("global", "sms1", "sms2"))
    relay = mkrepo(tmp_path, "relay-loc01", keys)
    g.import_archive(make_archive(tmp_path, keys, src_files, "edr-1"))
    g.promote("edr-1", "test")
    g.promote("edr-1", "prod")
    g.promote("edr-1", "prod", site="sms1")   # only region 1 gets it
    q = dict(rsh=None, log=lambda *_: None)
    assert distribute.sync(sms1, str(g.root), site="sms1", **q) == "edr-1"
    assert distribute.sync(sms2, str(g.root), site="sms2", **q) == "edr-1"  # falls back to prod pointer
    assert distribute.sync(relay, str(sms1.root), **q) == "edr-1"
    assert (relay.root / "published/prod/wazuh-cti/cti-snapshot.zip").exists()
    assert distribute.sync(relay, str(sms1.root), **q) == "edr-1"  # idempotent
    # a second bundle with one changed file is hard-linked against the first on the relay
    (src_files / "clamav" / "daily.cvd").write_bytes(os.urandom(512))
    g.import_archive(make_archive(tmp_path, keys, src_files, "edr-2"))
    g.promote("edr-2", "test")
    g.promote("edr-2", "prod")
    g.promote("edr-2", "prod", site="sms1")
    distribute.sync(sms1, str(g.root), site="sms1", **q)
    distribute.sync(relay, str(sms1.root), **q)
    a = relay.root / "bundles/edr-1/payload/clamav/main.cvd"
    b = relay.root / "bundles/edr-2/payload/clamav/main.cvd"
    assert os.stat(a).st_ino == os.stat(b).st_ino
    assert audit.verify(relay.audit_log) >= 4
    # nginx on the relay runs as another user: every published bundle directory must be world-readable
    for r in (g, sms1, relay):
        for d in (r.root / "bundles").iterdir():
            assert d.stat().st_mode & 0o005 == 0o005, f"{d} mode {oct(d.stat().st_mode)}"


@needs_rsync
def test_tampered_upstream_is_quarantined(tmp_path, keys, src_files):
    g, sms = mkrepo(tmp_path, "global", keys), mkrepo(tmp_path, "sms1", keys)
    g.import_archive(make_archive(tmp_path, keys, src_files, "edr-1"))
    g.promote("edr-1", "test")
    g.promote("edr-1", "prod")
    target = g.root / "bundles/edr-1/payload/clamav/main.cvd"
    target.write_bytes(b"trojaned")   # attacker modifies content on the upstream tier
    with pytest.raises(VerificationError):
        distribute.sync(sms, str(g.root), rsh=None, log=lambda *_: None)
    assert sms.current("prod") is None
    assert (sms.root / "rejected/edr-1").exists()
    assert "adopt.rejected" in sms.audit_log.read_text()


@needs_rsync
def test_transfer_window_and_bwlimit(tmp_path, keys, src_files):
    g, sms = mkrepo(tmp_path, "global", keys), mkrepo(tmp_path, "sms1", keys)
    (src_files / "wazuh" / "cti-snapshot.zip").write_bytes(os.urandom(96 * 1024))
    g.import_archive(make_archive(tmp_path, keys, src_files, "edr-1"))
    g.promote("edr-1", "test")
    g.promote("edr-1", "prod")
    noon = datetime(2026, 12, 23, 12, 0)
    with pytest.raises(WindowClosed):
        distribute.sync(sms, str(g.root), window="22:00-06:00", now=noon, rsh=None, log=lambda *_: None)
    start = time.monotonic()
    distribute.sync(sms, str(g.root), window="22:00-06:00", now=datetime(2026, 12, 23, 23, 30),
                    bwlimit_kbps=256, rsh=None, log=lambda *_: None)
    elapsed = time.monotonic() - start
    # ~110 KB at 256 kbps (32 KB/s) needs >= ~3 s; without the limit it takes milliseconds
    assert elapsed >= 2.0, elapsed


def test_window_parsing():
    assert distribute.in_window("22:00-06:00", datetime(2026, 1, 1, 23, 0))
    assert distribute.in_window("22:00-06:00", datetime(2026, 1, 1, 5, 59))
    assert not distribute.in_window("22:00-06:00", datetime(2026, 1, 1, 6, 0))
    assert distribute.in_window("13:00-14:00,22:00-23:00", datetime(2026, 1, 1, 13, 30))
    assert distribute.in_window(None) and distribute.in_window("always")
    assert distribute.kbps_to_rsync(64) == 7
    assert distribute.kbps_to_rsync(None) is None


def test_audit_tamper_detected(tmp_path):
    log = tmp_path / "audit.log"
    for i in range(5):
        audit.record(log, "test", n=i)
    assert audit.verify(log) == 5
    lines = log.read_text().splitlines()
    lines[2] = lines[2].replace('"n":2', '"n":99')
    log.write_text("\n".join(lines) + "\n")
    with pytest.raises(VerificationError, match="line 4"):
        audit.verify(log)
    del lines[2]
    assert "n" in audit.export_csv(tmp_path / "audit.log")


@needs_rsync
def test_redownloaded_identical_file_is_hard_linked(tmp_path, keys, src_files):
    # staging downloads every file again for each bundle; identical content must still be linked, not resent
    g, relay = mkrepo(tmp_path, "global", keys), mkrepo(tmp_path, "relay", keys)
    q = dict(rsh=None, log=lambda *_: None)
    for n in (1, 2):
        f = src_files / "clamav" / "main.cvd"
        data = f.read_bytes()
        f.unlink()
        f.write_bytes(data)                      # same content, new file, new mtime
        os.utime(f, (time.time() + n * 100, time.time() + n * 100))
        g.import_archive(make_archive(tmp_path, keys, src_files, f"edr-{n}"))
        g.promote(f"edr-{n}", "test")
        g.promote(f"edr-{n}", "prod")
        distribute.sync(relay, str(g.root), **q)
    a, b = (relay.root / f"bundles/edr-{n}/payload/clamav/main.cvd" for n in (1, 2))
    assert os.stat(a).st_ino == os.stat(b).st_ino
    assert os.stat(a).st_mtime == bundle.content_mtime(bundle.load_manifest(relay.root / "bundles/edr-1")
                                                        ["files"]["payload/clamav/main.cvd"]["sha256"])
