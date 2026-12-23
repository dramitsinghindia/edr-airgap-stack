"""edrctl command line."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from . import __version__, audit, bandwidth, bundle, distribute, ioc, policy, wazuh
from .errors import EdrError, WindowClosed
from .repo import Repo

DEFAULT_ROOT = os.environ.get("EDR_REPO", "/srv/edr-repo")


def _print(obj):
    print(json.dumps(obj, indent=2, sort_keys=True, default=str))


def cmd_bundle_build(a):
    sources = yaml.safe_load(Path(a.sources).read_text())
    base_m = json.loads(Path(a.base_manifest).read_text()) if a.base_manifest else None
    b = bundle.build(sources, Path(a.out), a.key, a.gnupg_home, a.passphrase_file, a.id,
                     base=base_m["bundle_id"] if base_m else None)
    print(bundle.pack(b, Path(a.out) / f"{b.name}.full.tar.xz"))
    if base_m:
        out, n, total = bundle.make_delta(b, base_m, Path(a.out) / f"{b.name}.delta-from-{base_m['bundle_id']}.tar.xz")
        print(f"{out}  ({n} of {total} files changed)")


def cmd_bundle_verify(a):
    m = bundle.verify(Path(a.path), Path(a.keyring))
    print(f"OK {m['bundle_id']} ({len(m['files'])} files)")


def _repo(a):
    return Repo(a.root, a.keyring)


def cmd_repo_import(a):
    print(_repo(a).import_archive(a.archive))


def cmd_repo_promote(a):
    _repo(a).promote(a.bundle, a.channel, a.site)
    print("ok")


def cmd_repo_rollback(a):
    print(_repo(a).rollback(a.channel, a.site))


def cmd_repo_status(a):
    _print(_repo(a).status())


def cmd_repo_gc(a):
    _print(_repo(a).gc(a.keep))


def cmd_repo_adopt(a):
    _repo(a).adopt(a.bundle)
    print("ok")


def cmd_sync(a):
    try:
        res = distribute.sync(_repo(a), a.upstream, a.channel, a.site, bwlimit_kbps=a.bwlimit_kbps,
                              window=a.window, force=a.force, rsh=a.rsh or distribute.DEFAULT_SSH)
    except WindowClosed as exc:
        print(f"skipped: {exc}")
        return 0
    print(res or "nothing to sync")


def cmd_policy_render(a):
    eff = policy.render(Path(a.policy_dir), Path(a.out))
    for g, e in eff.items():
        print(f"{g}: region={e['region']} level={e['settings']['telemetry.level']} eps={e['settings']['agent.eps']}")


def cmd_bw_budget(a):
    b = bandwidth.budget(a.link_kbps, a.cap_kbps, a.endpoints, a.level, a.notify_seconds)
    _print(b.__dict__ | {"verdict": "OK" if b.ok() else "OVER BUDGET"})
    if a.update_mb:
        print(f"update of {a.update_mb} MB at {a.cap_kbps} kbps: {bandwidth.transfer_hours(a.update_mb, a.cap_kbps):.1f} h")
    return 0 if b.ok() else 1


def cmd_shaper_relay(a):
    sys.stdout.write(bandwidth.render_relay(a.iface, a.cap_kbps))


def cmd_shaper_sms(a):
    locs = yaml.safe_load(Path(a.locations).read_text())["locations"]
    sys.stdout.write(bandwidth.render_sms(a.iface, locs, a.default_kbps))


def cmd_ioc_import(a):
    allow = set()
    if a.allowlist:
        allow = {ln.strip() for ln in Path(a.allowlist).read_text().splitlines() if ln.strip() and not ln.startswith("#")}
    _print(ioc.build(a.stix or (), a.openioc or (), a.csv or (), a.yara or (), Path(a.out), allow))


def cmd_audit_verify(a):
    print(f"OK {audit.verify(a.log)} records, chain intact")


def cmd_audit_export(a):
    sys.stdout.write(audit.export_csv(a.log))


def _api(a):
    return wazuh.WazuhAPI(a.api, a.user, os.environ.get("WAZUH_API_PASSWORD", a.password or ""), a.ca)


def cmd_report_fleet(a):
    rep = wazuh.fleet_report(_api(a).agents(), a.target_version, a.stale_days)
    _print(rep)
    return 1 if rep["outdated"] or rep["stale"] else 0


def cmd_report_unmanaged(a):
    missing = wazuh.unmanaged(_api(a).agents(), a.inventory)
    _print({"unmanaged": missing, "count": len(missing)})
    return 1 if missing else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="edrctl", description=__doc__)
    p.add_argument("--version", action="version", version=f"edrctl {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def repo_args(sp):
        sp.add_argument("--root", default=DEFAULT_ROOT, help="repository root (default $EDR_REPO or /srv/edr-repo)")
        sp.add_argument("--keyring", help="trusted signing keyring (default <root>/trust/edr-signing.gpg)")

    b = sub.add_parser("bundle", help="build and verify offline bundles").add_subparsers(dest="sub", required=True)
    s = b.add_parser("build", help="fetch sources, sign, pack (staging machine)")
    s.add_argument("--sources", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--key", required=True, help="GPG key id of the signing key")
    s.add_argument("--gnupg-home")
    s.add_argument("--passphrase-file")
    s.add_argument("--id")
    s.add_argument("--base-manifest", help="manifest.json of the bundle the air-gapped side already has, to make a delta")
    s.set_defaults(func=cmd_bundle_build)
    s = b.add_parser("verify")
    s.add_argument("path")
    s.add_argument("--keyring", required=True)
    s.set_defaults(func=cmd_bundle_verify)

    r = sub.add_parser("repo", help="content repository").add_subparsers(dest="sub", required=True)
    for name, fn, extra in (
        ("import", cmd_repo_import, [("archive", {})]),
        ("promote", cmd_repo_promote, [("bundle", {}), ("--channel", {"required": True}), ("--site", {})]),
        ("rollback", cmd_repo_rollback, [("--channel", {"default": "prod"}), ("--site", {})]),
        ("status", cmd_repo_status, []),
        ("gc", cmd_repo_gc, [("--keep", {"type": int, "default": 3})]),
        ("adopt", cmd_repo_adopt, [("bundle", {})]),
    ):
        s = r.add_parser(name)
        repo_args(s)
        for arg, kw in extra:
            s.add_argument(arg, **kw)
        s.set_defaults(func=fn)

    s = sub.add_parser("sync", help="pull the current bundle from the upstream tier")
    repo_args(s)
    s.add_argument("--upstream", required=True, help="host:/srv/edr-repo or a local path")
    s.add_argument("--channel", default="prod")
    s.add_argument("--site", help="read this site's pointer on the upstream (SMS pulling from Global)")
    s.add_argument("--bwlimit-kbps", type=int)
    s.add_argument("--window", help="e.g. 22:00-06:00; outside it the sync is skipped unless --force")
    s.add_argument("--force", action="store_true")
    s.add_argument("--rsh", help="override the SSH command used by rsync")
    s.set_defaults(func=cmd_sync)

    pol = sub.add_parser("policy").add_subparsers(dest="sub", required=True)
    s = pol.add_parser("render", help="merge policies and render Wazuh group configs")
    s.add_argument("--policy-dir", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_policy_render)

    bw = sub.add_parser("bandwidth").add_subparsers(dest="sub", required=True)
    s = bw.add_parser("budget", help="check a location's EDR traffic against its cap")
    s.add_argument("--link-kbps", type=int, required=True)
    s.add_argument("--cap-kbps", type=int, required=True)
    s.add_argument("--endpoints", type=int, required=True)
    s.add_argument("--level", default="standard", choices=policy.LEVELS)
    s.add_argument("--notify-seconds", type=int, default=60)
    s.add_argument("--update-mb", type=float)
    s.set_defaults(func=cmd_bw_budget)

    sh = sub.add_parser("shaper").add_subparsers(dest="sub", required=True)
    s = sh.add_parser("render-relay")
    s.add_argument("--iface", required=True)
    s.add_argument("--cap-kbps", type=int, required=True)
    s.set_defaults(func=cmd_shaper_relay)
    s = sh.add_parser("render-sms")
    s.add_argument("--iface", required=True)
    s.add_argument("--locations", required=True, help="YAML with a 'locations' list: name, relay_ip, cap_kbps")
    s.add_argument("--default-kbps", type=int, default=16)
    s.set_defaults(func=cmd_shaper_sms)

    io = sub.add_parser("ioc").add_subparsers(dest="sub", required=True)
    s = io.add_parser("import", help="STIX 2.x / OpenIOC / CSV -> Wazuh CDB lists + Velociraptor sweep CSV")
    s.add_argument("--stix", action="append")
    s.add_argument("--openioc", action="append")
    s.add_argument("--csv", action="append")
    s.add_argument("--yara", action="append")
    s.add_argument("--allowlist", help="file of values never to block (one per line)")
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_ioc_import)

    au = sub.add_parser("audit").add_subparsers(dest="sub", required=True)
    s = au.add_parser("verify")
    s.add_argument("log")
    s.set_defaults(func=cmd_audit_verify)
    s = au.add_parser("export")
    s.add_argument("log")
    s.set_defaults(func=cmd_audit_export)

    rp = sub.add_parser("report", help="fleet reports from the Wazuh API").add_subparsers(dest="sub", required=True)
    for name, fn in (("fleet", cmd_report_fleet), ("unmanaged", cmd_report_unmanaged)):
        s = rp.add_parser(name)
        s.add_argument("--api", required=True, help="https://master:55000")
        s.add_argument("--user", default="edr-reporter")
        s.add_argument("--password", help="prefer $WAZUH_API_PASSWORD")
        s.add_argument("--ca")
        if name == "fleet":
            s.add_argument("--target-version", required=True)
            s.add_argument("--stale-days", type=int, default=7)
        else:
            s.add_argument("--inventory", required=True, help="CSV export from AD/CMDB/scan with name[,ip]")
        s.set_defaults(func=fn)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rc = args.func(args)
    except EdrError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return rc or 0


if __name__ == "__main__":
    sys.exit(main())
