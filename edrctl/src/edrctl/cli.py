"""edrctl command line."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from . import __version__, audit, bandwidth, bundle, distribute, ioc, plan, policy, wazuh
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


def cmd_plan_check(a):
    p = plan.from_file(Path(a.deployment))
    if a.json:
        _print({"plan": p.to_dict(), "sizing": plan.sizing(p)})
        return 0
    sz = plan.sizing(p)
    g = p.defaults["growth_percent"]
    print(f"{p.name}: {sz['endpoints']} endpoints ({sz['planned_endpoints']} with {g} % growth), {sz['locations']} locations, "
          f"{sz['sms']} SMS, {len(p.indexers)} indexer node(s), DR {'yes' if p.dr_address else 'no'}")
    print(f"  {'SMS':<10}{'locations':>10}{'endpoints':>10}{'if a neighbour fails':>22}{'capacity':>10}{'room':>7}")
    for s in p.sms:
        ld = p.sms_load[s["name"]]
        fail = f"{ld['worst_case_endpoints']} ({ld['worst_case_if_failed'] or '-'} down)"
        print(f"  {s['name']:<10}{ld['locations']:>10}{ld['primary_endpoints']:>10}{fail:>22}"
              f"{ld['capacity_endpoints']:>10}{ld['room_endpoints']:>7}")
    print(f"  {'location':<16}{'sms':<8}{'standby':<9}{'endp':>5}{'max':>6}{'link':>6}{'cap':>5}  {'level':<9}{'eps':>4}{'use':>6}")
    for loc in sorted(p.locations, key=lambda x: (x.sms, x.name)):
        est = "~" if "endpoints" in loc.derived else " "
        print(f"  {loc.name:<16}{loc.sms:<8}{loc.standby or '-':<9}{est}{loc.endpoints:>4}{loc.max_endpoints:>6}"
              f"{loc.link_kbps:>6}{loc.cap_kbps:>5}  {loc.telemetry:<9}{loc.eps:>4}{loc.utilisation:>6.0%}")
    print("  (~ = assumed endpoint count; max = endpoints the cap carries at that level; use includes growth)")
    for w in p.warnings:
        print(f"warning: {w}")
    print("plan OK")
    return 0


def cmd_plan_render(a):
    p = plan.from_file(Path(a.deployment))
    for f in plan.render(p, Path(a.deployment).name, a.inventory, a.policies, a.report, a.configs):
        print(f"wrote {f}")
    for w in p.warnings:
        print(f"warning: {w}")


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


EPILOG = """exit codes:
  0  success (or nothing to do, or outside the transfer window)
  1  the command ran but found a problem: over budget, outdated/stale or unmanaged endpoints
  2  error: verification failed, bad input, upstream unreachable; details on stderr

environment:
  EDR_REPO            default repository root (otherwise /srv/edr-repo)
  WAZUH_API_PASSWORD  password for the report commands (preferred over --password)

Full reference: docs/edrctl-reference.md"""

RAW = argparse.RawDescriptionHelpFormatter


def _cmd(sub, name, help_, description, examples=""):
    """Add a sub-command with a one-line help, a description and examples."""
    text = description.strip()
    if examples:
        text += "\n\nexamples:\n" + "\n".join("  " + ln for ln in examples.strip().splitlines())
    return sub.add_parser(name, help=help_, description=text, formatter_class=RAW)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="edrctl", formatter_class=RAW, epilog=EPILOG,
        description="Control plane of the air-gapped EDR stack: signed offline update bundles, the tiered\n"
                    "content repository (Global -> SMS -> relay), policy rendering, bandwidth planning and\n"
                    "shaping, IOC import, the audit log and fleet reports.")
    p.add_argument("--version", action="version", version=f"edrctl {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def repo_args(sp):
        sp.add_argument("--root", default=DEFAULT_ROOT, metavar="DIR",
                        help="repository root (default: $EDR_REPO or /srv/edr-repo)")
        sp.add_argument("--keyring", metavar="FILE",
                        help="trusted OpenPGP keyring for bundle signatures (default: <root>/trust/edr-signing.gpg)")

    # ---- bundle ------------------------------------------------------------------------------
    b = sub.add_parser("bundle", help="build and verify signed offline update bundles",
                       description="Build bundles on the internet-side staging PC; verify them anywhere.")
    b = b.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    s = _cmd(b, "build", "fetch sources, check vendor signatures, sign, pack (staging PC)", """
Fetch every source listed in a sources file (staging/sources.yml), check vendor signatures and pinned
hashes, write a manifest with the SHA-256 and size of every file, sign it with the purchaser's
OpenPGP key and pack <id>.full.tar.xz. With --base-manifest, also write a delta archive that carries
only the files changed since that bundle.""", """
edrctl bundle build --sources staging/sources.yml --out /media/usb --key 0xA1B2C3D4
edrctl bundle build --sources staging/sources.yml --out /media/usb --key 0xA1B2C3D4 \\
       --base-manifest /media/usb/last-imported-manifest.json""")
    s.add_argument("--sources", required=True, metavar="FILE", help="sources file (YAML), e.g. staging/sources.yml")
    s.add_argument("--out", required=True, metavar="DIR", help="output directory for the bundle and archives")
    s.add_argument("--key", required=True, metavar="KEYID", help="OpenPGP key id or fingerprint of the signing key")
    s.add_argument("--gnupg-home", metavar="DIR", help="GnuPG home holding the signing key (default: ~/.gnupg)")
    s.add_argument("--passphrase-file", metavar="FILE", help="file holding the signing key passphrase")
    s.add_argument("--id", metavar="ID", help="bundle id (default: edr-YYYYMMDD-HHMMSS)")
    s.add_argument("--base-manifest", metavar="FILE",
                   help="manifest.json of the bundle the air-gapped side already has; adds a delta archive")
    s.set_defaults(func=cmd_bundle_build)
    s = _cmd(b, "verify", "verify an extracted bundle's signature and every file hash", """
Check the OpenPGP signature of manifest.json against a pinned keyring (gpgv), then the size and SHA-256
of every payload file, and refuse files the manifest does not list.""", """
edrctl bundle verify /srv/edr-repo/bundles/edr-20261224-010000 --keyring /srv/edr-repo/trust/edr-signing.gpg""")
    s.add_argument("path", help="directory of an extracted bundle")
    s.add_argument("--keyring", required=True, metavar="FILE", help="trusted OpenPGP keyring")
    s.set_defaults(func=cmd_bundle_verify)

    # ---- repo --------------------------------------------------------------------------------
    r = sub.add_parser("repo", help="manage a content repository (Global, SMS or relay)",
                       description="Import bundles, move channel pointers, roll back, clean up.")
    r = r.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    repo_cmds = (
        ("import", cmd_repo_import, "verify and import a bundle archive onto the staging channel", """
Extract a full or delta archive, verify the signature and every file (a delta is completed from its base
bundle with hard links), then publish it on the 'staging' channel. Every rejection is written to the
audit log and nothing is left behind.""", "edrctl repo import /media/usb/edr-20261224-010000.full.tar.xz",
         [("archive", {"help": "a .full.tar.xz or .delta-from-<base>.tar.xz archive"})]),
        ("promote", cmd_repo_promote, "point a channel (or one site's channel) at a bundle", """
Channels advance in order: staging -> test -> prod. With --site, set the pointer for one region only
(SMS sites pull their own pointer from Global), which allows region-by-region roll-out.""", """
edrctl repo promote edr-20261224-010000 --channel test
edrctl repo promote edr-20261224-010000 --channel prod
edrctl repo promote edr-20261224-010000 --channel prod --site sms1""",
         [("bundle", {"help": "bundle id"}),
          ("--channel", {"required": True, "choices": ["staging", "test", "prod"], "help": "channel to move"}),
          ("--site", {"metavar": "SITE", "help": "move only this site's pointer (e.g. sms1)"})]),
        ("rollback", cmd_repo_rollback, "move a channel back to the bundle it pointed to before", """
Restore the previous pointer of a channel (or of one site's channel). Downstream tiers follow on their
next sync.""", "edrctl repo rollback --channel prod --site sms2",
         [("--channel", {"default": "prod", "choices": ["staging", "test", "prod"], "help": "channel (default: prod)"}),
          ("--site", {"metavar": "SITE", "help": "roll back only this site's pointer"})]),
        ("status", cmd_repo_status, "show bundles and channel pointers (JSON)", """
Print the bundles held and every channel and site pointer. Rejected bundles are kept in <root>/rejected/.""",
         "edrctl repo status --root /srv/edr-repo", []),
        ("gc", cmd_repo_gc, "delete old bundles that no channel points to", """
Keep every bundle a channel or site pointer references and the newest --keep bundles (bases for\ndeltas); delete the rest. Deletions are audited.""",
         "edrctl repo gc --keep 3", [("--keep", {"type": int, "default": 3, "metavar": "N",
                                                  "help": "newest bundles always kept (default: 3)"})]),
        ("adopt", cmd_repo_adopt, "verify a bundle placed in bundles/ by other means", """
Verify a bundle directory that was copied into <root>/bundles/ by hand (e.g. from removable media at a
relay); a bundle that fails is moved to rejected/ and audited. 'sync' does this automatically.""",
         "edrctl repo adopt edr-20261224-010000", [("bundle", {"help": "bundle id (directory name under bundles/)"})]),
    )
    for name, fn, help_, desc, ex, extra in repo_cmds:
        s = _cmd(r, name, help_, desc, ex)
        repo_args(s)
        for arg, kw in extra:
            s.add_argument(arg, **kw)
        s.set_defaults(func=fn)

    # ---- sync --------------------------------------------------------------------------------
    s = _cmd(sub, "sync", "pull the current bundle from the upstream tier and verify it", """
Read the upstream's channel pointer (or the pointer of --site), pull that bundle over rsync/SSH with
checksums, hard links against the previous bundle and resumable transfers, verify it with the local
keyring and publish it on the same channel locally. Runs from edr-sync.timer on SMS and relays.
A tampered bundle is moved to rejected/, audited, and the current bundle stays published.""", """
edrctl sync --upstream edr@global:/srv/edr-repo --site sms1                  # on an SMS
edrctl sync --upstream edr@sms1:/srv/edr-repo --bwlimit-kbps 16 --window 22:00-06:00   # on a relay""")
    repo_args(s)
    s.add_argument("--upstream", required=True, metavar="SRC", help="user@host:/srv/edr-repo, or a local path")
    s.add_argument("--channel", default="prod", choices=["staging", "test", "prod"], help="channel to follow (default: prod)")
    s.add_argument("--site", metavar="SITE", help="follow this site's pointer on the upstream (an SMS pulling from Global)")
    s.add_argument("--bwlimit-kbps", type=int, metavar="KBPS", help="transfer rate limit in kbit/s")
    s.add_argument("--window", metavar="HH:MM-HH:MM", help="transfer window, e.g. 22:00-06:00; outside it the run is skipped")
    s.add_argument("--force", action="store_true", help="ignore the transfer window")
    s.add_argument("--rsh", metavar="CMD", help="SSH command for rsync (default: ssh with AES-GCM/ChaCha20 and batch mode)")
    s.set_defaults(func=cmd_sync)

    # ---- plan --------------------------------------------------------------------------------
    pl = sub.add_parser("plan", help="check a deployment description and generate inventory and policies",
                        description="One deployment file (number of SMS and indexers, locations, links, endpoint counts)\n"
                                    "drives the Ansible inventory, location policies and sizing report.",
                        formatter_class=RAW)
    pl = pl.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    s = _cmd(pl, "check", "validate a deployment file and show the derived plan", """
Validate deployment.yml (and its locations CSV), derive what was left out - each location's endpoint
count, SMS, standby SMS, EDR cap, telemetry level and event rate - and check that it can work with the
planned growth: every location fits its cap, every SMS can carry its locations plus a failed
neighbour's, no duplicate names, addresses or overlapping LANs, and 1 or 3+ indexer nodes. Shows the
room left on every SMS and location, and how many SMS the estate needs if it does not fit.
No size is built in: SMS, indexers, locations, capacities and the traffic model all come from the file.
Exit code 2 with every problem listed when the plan cannot work.""", """
edrctl plan check deployment/deployment.yml
edrctl plan check deployment/deployment.yml --json > plan.json""")
    s.add_argument("deployment", help="deployment file (YAML); see deployment/deployment.yml")
    s.add_argument("--json", action="store_true", help="print the full derived plan and sizing as JSON")
    s.set_defaults(func=cmd_plan_check)
    s = _cmd(pl, "render", "write the Ansible inventory, location policies and sizing report", """
Check the plan, then write <inventory>/hosts.yml, <inventory>/group_vars/all/plan.yml, one policy file
per location in <policies>/groups/ (and a region file per SMS if missing), a Markdown sizing report,
and with --configs the branding file the endpoint installers read (<configs>/branding.json).
Generated files say so in their first line; policy files of locations no longer in the plan are
removed. Hand-edited files (global.yml, regions/*.yml, endpoints.yml) are never overwritten.""", """
edrctl plan render deployment/deployment.yml --inventory ansible/inventories/production \\
       --policies policies --report docs/deployment-plan.md --configs configs""")
    s.add_argument("deployment", help="deployment file (YAML)")
    s.add_argument("--inventory", metavar="DIR", help="Ansible inventory directory to write")
    s.add_argument("--policies", metavar="DIR", help="policy directory to write location policies into")
    s.add_argument("--report", metavar="FILE", help="Markdown sizing report to write")
    s.add_argument("--configs", metavar="DIR", help="write branding.json (product name, service names) for the installers here")
    s.set_defaults(func=cmd_plan_render)

    # ---- policy ------------------------------------------------------------------------------
    pol = sub.add_parser("policy", help="render endpoint policies into Wazuh group configurations",
                         description="Merge global -> region -> group policy files into agent.conf files.")
    pol = pol.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    s = _cmd(pol, "render", "merge policies and write one agent.conf per group", """
Merge <dir>/global.yml, <dir>/regions/<region>.yml and <dir>/groups/<group>.yml (later files override
earlier ones; keys listed under 'locked' cannot be overridden further down) and write
<out>/<group>/agent.conf and effective.json. The Wazuh role uploads them as agent groups.""", """
edrctl policy render --policy-dir policies --out build/wazuh-groups""")
    s.add_argument("--policy-dir", required=True, metavar="DIR", help="directory with global.yml, regions/, groups/")
    s.add_argument("--out", required=True, metavar="DIR", help="output directory")
    s.set_defaults(func=cmd_policy_render)

    # ---- bandwidth / shaper ------------------------------------------------------------------
    bw = sub.add_parser("bandwidth", help="plan EDR traffic for a location",
                        description="Estimate a location's EDR traffic against its WAN link and cap.")
    bw = bw.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    s = _cmd(bw, "budget", "check a location's EDR traffic against its cap", """
Estimate daily EDR traffic for a number of endpoints at a telemetry level and compare it with the cap.
Exit code 1 when over budget. With --update-mb, also print how long an update of that size takes.""", """
edrctl bandwidth budget --link-kbps 64 --cap-kbps 16 --endpoints 14 --level minimal --update-mb 5""")
    s.add_argument("--link-kbps", type=int, required=True, metavar="KBPS", help="WAN link speed")
    s.add_argument("--cap-kbps", type=int, required=True, metavar="KBPS", help="EDR share of the link (relay cap)")
    s.add_argument("--endpoints", type=int, required=True, metavar="N", help="endpoints at the location")
    s.add_argument("--level", default="standard", choices=policy.LEVELS, help="telemetry level (default: standard)")
    s.add_argument("--notify-seconds", type=int, default=60, metavar="S", help="agent keep-alive interval (default: 60)")
    s.add_argument("--update-mb", type=float, metavar="MB", help="also estimate transfer time for an update of this size")
    s.set_defaults(func=cmd_bw_budget)

    sh = sub.add_parser("shaper", help="generate tc (HTB) shaping scripts for relays and SMS",
                        description="Print shell scripts that apply HTB traffic shaping with tc.")
    sh = sh.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    s = _cmd(sh, "render-relay", "shaper for a location relay's WAN interface", """
Two HTB classes under the cap: control (the Wazuh and Velociraptor tunnel ports, highest priority) and
bulk (content sync over SSH and anything else), which may only borrow what control is not using.""", """
edrctl shaper render-relay --iface eth0 --cap-kbps 16 > /etc/edr-shaper.sh && sh /etc/edr-shaper.sh""")
    s.add_argument("--iface", required=True, metavar="IF", help="WAN interface")
    s.add_argument("--cap-kbps", type=int, required=True, metavar="KBPS", help="EDR cap for the location")
    s.set_defaults(func=cmd_shaper_relay)
    s = _cmd(sh, "render-sms", "shaper for an SMS: one class per location relay", """
One HTB class per relay address, so traffic towards each location is held to that location's cap.""", """
edrctl shaper render-sms --iface eth0 --locations /etc/edr-locations.yml > /etc/edr-shaper.sh""")
    s.add_argument("--iface", required=True, metavar="IF", help="WAN interface")
    s.add_argument("--locations", required=True, metavar="FILE",
                   help="YAML with a 'locations' list of {name, relay_ip, cap_kbps}")
    s.add_argument("--default-kbps", type=int, default=16, metavar="KBPS", help="cap when a location has none (default: 16)")
    s.set_defaults(func=cmd_shaper_sms)

    # ---- ioc ---------------------------------------------------------------------------------
    io = sub.add_parser("ioc", help="import indicators of compromise",
                        description="Convert threat intelligence into Wazuh CDB lists and a Velociraptor sweep file.")
    io = io.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    s = _cmd(io, "import", "STIX 2.x / OpenIOC / CSV -> Wazuh CDB lists + sweep CSV + YARA", """
Read indicators (SHA-256, MD5, IP addresses, domains) from any number of files, drop allowlisted values and
write edr-ioc-sha256, edr-ioc-md5, edr-ioc-ip and edr-ioc-domain (Wazuh CDB lists), iocs.csv (for the
Custom.EDR.IOCSweep hunt), iocs.yar and summary.json. CSV header: Type,Value[,Source] with Type one of
sha256, md5, ip, domain (sha-256, ipv4, ip-dst, hostname, domain-name are also accepted).""", """
edrctl ioc import --stix feed.json --csv local-iocs.csv --allowlist allow.txt --out build/ioc""")
    s.add_argument("--stix", action="append", metavar="FILE", help="STIX 2.x bundle (repeatable)")
    s.add_argument("--openioc", action="append", metavar="FILE", help="OpenIOC 1.x XML (repeatable)")
    s.add_argument("--csv", action="append", metavar="FILE", help="CSV with a Type,Value[,Source] header (repeatable)")
    s.add_argument("--yara", action="append", metavar="FILE", help="YARA rules to include in iocs.yar (repeatable)")
    s.add_argument("--allowlist", metavar="FILE", help="values never to block, one per line ('#' comments)")
    s.add_argument("--out", required=True, metavar="DIR", help="output directory")
    s.set_defaults(func=cmd_ioc_import)

    # ---- audit -------------------------------------------------------------------------------
    au = sub.add_parser("audit", help="check and export the hash-chained audit log",
                        description="Every import, promotion, rollback, sync and rejection is a hash-chained record.")
    au = au.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    s = _cmd(au, "verify", "check that no audit record was changed or removed", """
Recompute the hash chain; any edited, removed or reordered record makes the command fail.""",
             "edrctl audit verify /srv/edr-repo/audit.log")
    s.add_argument("log", help="audit log file, normally <root>/audit.log")
    s.set_defaults(func=cmd_audit_verify)
    s = _cmd(au, "export", "print the audit log as CSV (for the SIEM or a report)", "Write CSV to stdout.",
             "edrctl audit export /srv/edr-repo/audit.log > audit.csv")
    s.add_argument("log", help="audit log file")
    s.set_defaults(func=cmd_audit_export)

    # ---- report ------------------------------------------------------------------------------
    rp = sub.add_parser("report", help="fleet reports from the Wazuh API",
                        description="Agent health and coverage reports; exit code 1 when something needs action.")
    rp = rp.add_subparsers(dest="sub", required=True, metavar="SUBCOMMAND")
    reports = (
        ("fleet", cmd_report_fleet, "agents by status and SMS; outdated and stale agents", """
Count agents by status and by SMS node, and list agents older than --target-version or not seen for
--stale-days. Exit code 1 when any are listed.""", """
WAZUH_API_PASSWORD=... edrctl report fleet --api https://10.0.0.11:55000 --ca .pki/root-ca.pem \\
       --target-version 4.14.12 --stale-days 3"""),
        ("unmanaged", cmd_report_unmanaged, "machines in an inventory that have no EDR agent", """
Compare an inventory export (Active Directory, CMDB or a network scan; CSV with name[,ip]) with the
enrolled agents and list the machines without one.""", """
edrctl report unmanaged --api https://10.0.0.11:55000 --ca .pki/root-ca.pem --inventory ad-computers.csv"""),
    )
    for name, fn, help_, desc, ex in reports:
        s = _cmd(rp, name, help_, desc, ex)
        s.add_argument("--api", required=True, metavar="URL", help="Wazuh API, e.g. https://master:55000 (https only)")
        s.add_argument("--user", default="edr-reporter", help="API user (default: edr-reporter)")
        s.add_argument("--password", help="API password; prefer $WAZUH_API_PASSWORD")
        s.add_argument("--ca", metavar="FILE", help="CA certificate that signed the API certificate")
        if name == "fleet":
            s.add_argument("--target-version", required=True, metavar="VER", help="expected agent version, e.g. 4.14.12")
            s.add_argument("--stale-days", type=int, default=7, metavar="N", help="days without contact before an agent is stale (default: 7)")
        else:
            s.add_argument("--inventory", required=True, metavar="FILE", help="CSV export with name[,ip]")
        s.set_defaults(func=fn)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rc = args.func(args)
    except EdrError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:          # output piped into head/less that exited early
        sys.stderr.close()
        return 0
    return rc or 0


if __name__ == "__main__":
    sys.exit(main())
