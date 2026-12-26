#!/usr/bin/env python3
"""Build the single-file agent installers from a bundle payload.

One file per platform carries every endpoint component, so an endpoint is installed with one command:

    <Product>-Setup.exe                         Windows (NSIS; silent: /S /RELAY=ip /PASSWORDFILE=file)
    <short>-edr-agent-linux-x86_64.run          Linux x86-64 (deb and rpm inside)
    <short>-edr-agent-linux-aarch64.run         Linux ARM64
    <short>-edr-agent-macos.run                 macOS (Intel and Apple silicon)
    <short>-edr-agent-freebsd-amd64.run         FreeBSD

Runs as the last source of the bundle build (staging/sources.yml), after the vendor files are downloaded
and checked, so the packages are inside the signed bundle and every relay serves them at /agent/.

    python3 tools/build_agent_packages.py --payload <bundle payload dir> --out <payload>/agent

Optional code signing of the Windows setup (osslsigncode): EDR_CODESIGN_PFX=<file.pfx> and
EDR_CODESIGN_PASSWORD_FILE=<file>, optionally EDR_CODESIGN_TIMESTAMP_URL (none in an air gap).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def versions() -> dict:
    return yaml.safe_load((ROOT / "VERSIONS.yml").read_text())


def platforms(v: dict) -> dict:
    """Files each package embeds, as paths relative to the bundle payload. '?' marks optional files."""
    w, vr, f = v["wazuh"], v["velociraptor"], v["falco"]
    common_ar = ["edr-config/root-ca.pem?", "edr-config/branding.json"]
    return {
        "windows": {
            "installer": "agents/windows/Install-EDRAgent.ps1",
            "files": [f"wazuh-packages/wazuh-agent-{w}-1.msi", "sysmon/Sysmon64.exe",
                      f"velociraptor/velociraptor-v{vr}-windows-amd64.exe", "edr-config/sysmon/sysmonconfig-edr.xml",
                      *[f"edr-config/active-response/{n}" for n in ("isolate-host.cmd", "isolate-host.ps1",
                                                                  "edr-response.cmd", "edr-response.ps1")], *common_ar],
        },
        "linux-x86_64": {
            "installer": "agents/linux/install-edr-agent.sh",
            "files": [f"wazuh-packages/wazuh-agent_{w}-1_amd64.deb", f"wazuh-packages/wazuh-agent-{w}-1.x86_64.rpm",
                      f"velociraptor/velociraptor-v{vr}-linux-amd64-musl", f"falco/falco-{f}-x86_64.deb?",
                      f"falco/falco-{f}-x86_64.rpm?", *LINUX_CONFIG, *common_ar],
        },
        "linux-aarch64": {
            "installer": "agents/linux/install-edr-agent.sh",
            "files": [f"wazuh-packages/wazuh-agent_{w}-1_arm64.deb", f"wazuh-packages/wazuh-agent-{w}-1.aarch64.rpm",
                      f"velociraptor/velociraptor-v{vr}-linux-arm64", *LINUX_CONFIG, *common_ar],
        },
        "macos": {
            "installer": "agents/macos/install-edr-agent.sh",
            "files": [f"wazuh-packages/wazuh-agent-{w}-1.intel64.pkg", f"wazuh-packages/wazuh-agent-{w}-1.arm64.pkg",
                      f"velociraptor/velociraptor-v{vr}-darwin-amd64", f"velociraptor/velociraptor-v{vr}-darwin-arm64",
                      "edr-config/active-response/isolate-host", "edr-config/active-response/edr-response", *common_ar],
        },
        "freebsd-amd64": {
            "installer": "agents/freebsd/install-edr-agent.sh",
            "files": [f"velociraptor/velociraptor-v{v['velociraptor_freebsd']}-freebsd-amd64", "edr-config/clamav/freshclam.conf",
                      "edr-config/active-response/isolate-host", "edr-config/active-response/edr-response", *common_ar],
        },
    }


LINUX_CONFIG = ["edr-config/active-response/isolate-host", "edr-config/active-response/edr-response",
                "edr-config/auditd/edr.rules", "edr-config/clamav/freshclam.conf", "edr-config/falco/falco.edr.yaml"]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def stage(payload: Path, spec: dict, dest: Path) -> list[str]:
    """Copy the platform's files into dest/payload/ and write manifest.json + checksums.sha256."""
    files, missing = [], []
    for rel in spec["files"]:
        optional = rel.endswith("?")
        rel = rel.rstrip("?")
        src = payload / rel
        if not src.is_file():
            if not optional:
                missing.append(rel)
            continue
        (dest / "payload" / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest / "payload" / rel)
        files.append(rel)
    if missing:
        raise SystemExit(f"missing in the bundle payload: {missing}")
    installer = ROOT / spec["installer"]
    shutil.copy2(installer, dest / installer.name)
    manifest = {"schema": 1, "files": {f"payload/{rel}": {"sha256": sha256(dest / "payload" / rel),
                                                          "size": (dest / "payload" / rel).stat().st_size} for rel in files}}
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    sums = [f"{sha256(dest / installer.name)}  {installer.name}"]
    sums += [f"{manifest['files']['payload/' + rel]['sha256']}  payload/{rel}" for rel in files]
    (dest / "checksums.sha256").write_text("\n".join(sums) + "\n")
    return files


# ------------------------------------------------------------------ self-extracting .run (POSIX)

RUN_HEADER = r'''#!/bin/sh
# @PRODUCT@ agent installer for @PLATFORM@ (single file, self-extracting).
#
#   sudo sh @FILE@ --relay <relay address> --password-file <file> [installer options]
#
# Every component is inside; only per-location settings are read from the relay. Options are passed
# to the installer (--help lists them). Contents are checked against embedded SHA-256 checksums.
set -eu
SKIP=@LINES@
TMPD=$(mktemp -d "${TMPDIR:-/tmp}/@SHORT@-agent.XXXXXX"); trap 'rm -rf "$TMPD"' EXIT INT TERM
tail -n +"$SKIP" "$0" | gzip -dc | tar -xf - -C "$TMPD"
hash() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
         elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
         else sha256 -q "$1"; fi; }
while read -r sum path; do
  [ "$(hash "$TMPD/$path")" = "$sum" ] || { echo "package damaged: $path" >&2; exit 1; }
done < "$TMPD/checksums.sha256"
case "${1:-}" in --extract) cp -R "$TMPD/." "${2:-.}"; echo "extracted to ${2:-.}"; exit 0 ;; esac
sh "$TMPD/@INSTALLER@" --source "$TMPD" "$@"
exit $?
'''


def _tar_gz(src: Path) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tar:
        for p in sorted(src.rglob("*")):
            info = tar.gettarinfo(str(p), arcname=str(p.relative_to(src)))
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = 0
            if p.is_file():
                with open(p, "rb") as f:
                    tar.addfile(info, f)
            else:
                tar.addfile(info)
    return buf.getvalue()


def build_run(stage_dir: Path, out: Path, brand: dict, platform: str, installer: str) -> Path:
    name = f"{brand['short_name']}-edr-agent-{platform}.run"
    header = (RUN_HEADER.replace("@PRODUCT@", brand["product_name"]).replace("@PLATFORM@", platform)
              .replace("@FILE@", name).replace("@SHORT@", brand["short_name"]).replace("@INSTALLER@", installer))
    lines = header.count("\n") + 1
    header = header.replace("@LINES@", str(lines))
    target = out / name
    with open(target, "wb") as f:
        f.write(header.encode())
        f.write(_tar_gz(stage_dir))
    target.chmod(0o755)
    return target


# ------------------------------------------------------------------ Windows setup (NSIS)

NSI = r'''Unicode true
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "nsDialogs.nsh"
!include "x64.nsh"

Name "@PRODUCT@"
Caption "@PRODUCT@ agent setup"
OutFile "@OUTFILE@"
RequestExecutionLevel admin
ShowInstDetails show
BrandingText "@PRODUCT@"
VIProductVersion "@VIVERSION@"
VIAddVersionKey "ProductName" "@PRODUCT@"
VIAddVersionKey "FileDescription" "@PRODUCT@ agent setup"
VIAddVersionKey "ProductVersion" "@VERSION@"
VIAddVersionKey "FileVersion" "@VERSION@"
VIAddVersionKey "LegalCopyright" "See THIRD-PARTY-NOTICES.md for component licences"

Var Relay
Var Password
Var PasswordFile
Var Group
Var Standby
Var WhatIf
Var NoDecoys
Var RelayField
Var PasswordField

Page custom ParamsPage ParamsLeave
Page instfiles

Function .onInit
  SetShellVarContext all          ; $APPDATA = C:\ProgramData (machine-wide)
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/RELAY=" $Relay
  ${GetOptions} $R0 "/PASSWORD=" $Password
  ${GetOptions} $R0 "/PASSWORDFILE=" $PasswordFile
  ${GetOptions} $R0 "/GROUP=" $Group
  ${GetOptions} $R0 "/STANDBY=" $Standby
  ClearErrors
  ${GetOptions} $R0 "/WHATIF" $R1
  ${IfNot} ${Errors}
    StrCpy $WhatIf "1"
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "/NODECOYS" $R1
  ${IfNot} ${Errors}
    StrCpy $NoDecoys "1"
  ${EndIf}
  ${If} ${Silent}
    ${If} $Relay == ""
    ${OrIf} $Password$PasswordFile == ""
      SetErrorLevel 2
      Abort
    ${EndIf}
  ${EndIf}
FunctionEnd

Function ParamsPage
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 24u "Install the @PRODUCT@ agent: enter this location's relay address and the enrollment password."
  Pop $0
  ${NSD_CreateLabel} 0 32u 30% 12u "Relay address"
  Pop $0
  ${NSD_CreateText} 32% 30u 68% 12u "$Relay"
  Pop $RelayField
  ${NSD_CreateLabel} 0 52u 30% 12u "Enrollment password"
  Pop $0
  ${NSD_CreatePassword} 32% 50u 68% 12u ""
  Pop $PasswordField
  nsDialogs::Show
FunctionEnd

Function ParamsLeave
  ${NSD_GetText} $RelayField $Relay
  ${NSD_GetText} $PasswordField $Password
  ${If} $Relay == ""
  ${OrIf} $Password == ""
    MessageBox MB_ICONEXCLAMATION "Relay address and enrollment password are required."
    Abort
  ${EndIf}
FunctionEnd

Section "Install"
  InitPluginsDir
  SetOutPath "$PLUGINSDIR\pkg"
  File /r "@STAGE@\*"
  ${If} $PasswordFile == ""
    FileOpen $1 "$PLUGINSDIR\authd.pass" w
    FileWrite $1 $Password
    FileClose $1
    StrCpy $PasswordFile "$PLUGINSDIR\authd.pass"
  ${EndIf}
  StrCpy $2 '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\pkg\Install-EDRAgent.ps1"'
  StrCpy $2 '$2 -Relay "$Relay" -EnrollmentPasswordFile "$PasswordFile" -SourcePath "$PLUGINSDIR\pkg\payload"'
  StrCpy $2 '$2 -LogFile "$APPDATA\@PRODUCT@\setup.log"'
  ${If} $Group != ""
    StrCpy $2 '$2 -Group "$Group"'
  ${EndIf}
  ${If} $Standby != ""
    StrCpy $2 '$2 -StandbyRelay "$Standby"'
  ${EndIf}
  ${If} $NoDecoys == "1"
    StrCpy $2 '$2 -NoDecoys'
  ${EndIf}
  ${If} $WhatIf == "1"
    StrCpy $2 '$2 -WhatIf'
  ${EndIf}
  ${If} ${RunningX64}
    ${DisableX64FSRedirection}
  ${EndIf}
  DetailPrint "Installing the @PRODUCT@ agent..."
  nsExec::ExecToLog '"$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" $2'
  Pop $0
  ${If} ${RunningX64}
    ${EnableX64FSRedirection}
  ${EndIf}
  Delete "$PLUGINSDIR\authd.pass"
  ${If} $0 != "0"
    DetailPrint "Installation failed (exit code $0); see $APPDATA\@PRODUCT@\setup.log"
    SetErrorLevel 1
    Abort "Installation failed"
  ${EndIf}
  DetailPrint "The @PRODUCT@ agent is installed."
SectionEnd
'''


def build_setup_exe(stage_dir: Path, out: Path, brand: dict, version: str) -> Path:
    if not shutil.which("makensis"):
        raise SystemExit("makensis (NSIS) is required to build the Windows setup: apt install nsis")
    product = brand["product_name"]
    outfile = out / (re.sub(r"[^A-Za-z0-9]", "", product) + "-Setup.exe")
    nums = (re.findall(r"\d+", version) + ["0"] * 4)[:4]
    script = (NSI.replace("@PRODUCT@", product).replace("@OUTFILE@", str(outfile)).replace("@STAGE@", str(stage_dir))
              .replace("@VERSION@", version).replace("@VIVERSION@", ".".join(nums)))
    with tempfile.NamedTemporaryFile("w", suffix=".nsi", delete=False) as f:
        f.write(script)
        nsi = f.name
    try:
        res = subprocess.run(["makensis", "-V2", "-WX", "-INPUTCHARSET", "UTF8", nsi], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise SystemExit(f"makensis failed:\n{res.stdout}\n{res.stderr}")
    finally:
        os.unlink(nsi)
    sign(outfile, product)
    return outfile


def sign(exe: Path, product: str) -> None:
    pfx, pwfile = os.environ.get("EDR_CODESIGN_PFX"), os.environ.get("EDR_CODESIGN_PASSWORD_FILE")
    if not pfx:
        print(f"note: {exe.name} is not code-signed (set EDR_CODESIGN_PFX to sign it)", file=sys.stderr)
        return
    if not shutil.which("osslsigncode"):
        raise SystemExit("osslsigncode is required for code signing: apt install osslsigncode")
    signed = exe.with_suffix(".signed.exe")
    cmd = ["osslsigncode", "sign", "-pkcs12", pfx, "-n", f"{product} agent setup", "-h", "sha256", "-in", str(exe), "-out", str(signed)]
    if pwfile:
        cmd[4:4] = ["-readpass", pwfile]
    if os.environ.get("EDR_CODESIGN_TIMESTAMP_URL"):
        cmd += ["-ts", os.environ["EDR_CODESIGN_TIMESTAMP_URL"]]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise SystemExit(f"code signing failed: {res.stderr or res.stdout}")
    signed.replace(exe)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--payload", required=True, type=Path, help="bundle payload directory (components as subdirectories)")
    ap.add_argument("--out", required=True, type=Path, help="output directory, normally <payload>/agent")
    ap.add_argument("--only", action="append", help="build only these platforms (repeatable)")
    a = ap.parse_args(argv)
    v = versions()
    payload = a.payload.resolve()
    brand_file = payload / "edr-config" / "branding.json"
    brand = json.loads(brand_file.read_text()) if brand_file.exists() else {"product_name": "EDR", "short_name": "edr"}
    # makensis runs in a build directory, so its output path must be absolute
    a.out, a.payload = a.out.resolve(), a.payload.resolve()
    a.out.mkdir(parents=True, exist_ok=True)
    built = []
    for name, spec in platforms(v).items():
        if a.only and name not in a.only:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp) / "pkg"
            sd.mkdir()
            stage(payload, spec, sd)
            if name == "windows":
                built.append(build_setup_exe(sd, a.out, brand, str(v["wazuh"])))
            else:
                built.append(build_run(sd, a.out, brand, name, Path(spec["installer"]).name))
    readme = [f"{brand['product_name']} agent installers (one file per platform)", ""]
    for f in built:
        readme.append(f"{f.name}  sha256 {sha256(f)}")
    readme += ["", "Windows:  <Setup>.exe /S /RELAY=<relay> /PASSWORDFILE=<file>   (or run it and fill in the two fields)",
               "Others:   sudo sh <file>.run --relay <relay> --password-file <file>", ""]
    (a.out / "README.txt").write_text("\n".join(readme))
    for f in built:
        print(f"built {f} ({f.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
