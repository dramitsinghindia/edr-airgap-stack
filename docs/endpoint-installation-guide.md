# Endpoint installation guide

For the person who installs Kavach EDR on computers at a location. One file per operating system installs
everything; no other software is needed. (File and service names follow the product name your organisation
has configured; the examples use "Kavach EDR".)

## Before you start

You need:

* **The relay address** of your location (for example `10.101.1.5`), from your EDR administrator.
* **The enrollment password**, preferably as a file (for example on a protected share). Do not type it into
  scripts or e-mails.
* **Administrator rights** on the computer.
* Network access from the computer to the relay on ports **8080, 1514, 1515 and 8000**.

Download the installer for the computer's system from the relay in a browser or with `curl`:
`http://<relay address>:8080/agent/`. The page lists the files and their SHA-256 checksums (`README.txt`).

| System | File |
|---|---|
| Windows 10/11, Windows Server | `KavachEDR-Setup.exe` |
| Linux on Intel/AMD (Ubuntu, Debian, RHEL, Rocky, Alma, Oracle, SUSE) | `kavach-edr-agent-linux-x86_64.run` |
| Linux on ARM | `kavach-edr-agent-linux-aarch64.run` |
| macOS | `kavach-edr-agent-macos.run` |
| FreeBSD | `kavach-edr-agent-freebsd-amd64.run` |

## Windows

**By hand**

1. Right-click `KavachEDR-Setup.exe` › *Run as administrator*. If Windows shows "unknown publisher", your
   organisation has not signed the file; check its checksum against `README.txt` on the relay, then continue.
2. Enter the **relay address** and the **enrollment password**, click *Install*.
3. Wait for "The Kavach EDR agent is installed" (one to three minutes). No restart is needed.

**Silently** (group policy startup script, SCCM/MECM, Intune, remote shell)

```bat
KavachEDR-Setup.exe /S /RELAY=10.101.1.5 /PASSWORDFILE=\\server\edr$\authd.pass
```

| Option | Meaning |
|---|---|
| `/S` | Silent: no windows |
| `/RELAY=` | Relay address (required) |
| `/PASSWORDFILE=` or `/PASSWORD=` | Enrollment password (required; prefer the file) |
| `/GROUP=`, `/STANDBY=` | Override the location group or standby relay the relay reports (rarely needed) |
| `/NODECOYS` | Do not place the ransomware decoy files (servers where the administrator asks for it) |
| `/WHATIF` | Show what would be done, change nothing (use on a test machine first) |

Exit codes: **0** installed, **1** installation failed, **2** relay or password missing. The log is
`C:\ProgramData\Kavach EDR\setup.log`.

## Linux, macOS, FreeBSD

```sh
sudo sh kavach-edr-agent-linux-x86_64.run --relay 10.101.1.5 --password-file /root/authd.pass
```

* On Docker or Kubernetes hosts, add `--containers`.
* `--no-decoys` leaves out the ransomware decoy files (only when the administrator asks for it).
* On macOS, deploy through your MDM together with a privacy profile (PPPC) that grants Full Disk Access to
  the agent and to `/usr/local/sbin/kavach-responder` (your administrator provides it).
* `--dry-run` (Linux, FreeBSD) shows what would be done. `--extract DIR` only unpacks the file.
* The file checks every part of itself before it starts; "package damaged" means the download is
  incomplete or was changed: download it again.

## The decoy files

Setup places three hidden files, `!0000-edr-decoy.docx`, `!0000-edr-decoy.pdf` and `zzzz-edr-decoy.xlsx`,
in each user's Documents folder and in Public Documents (Linux: `/root`, each home folder, `/srv`,
`/opt`). They are bait for ransomware. **Do not open-and-save, move, rename or delete them**: the
computer is cut off from the network at once (only the EDR stays connected) until the SOC releases it.
Opening one to look at it is harmless. If a user asks about them, they belong to the security software.

## Check that it worked

| System | Check |
|---|---|
| Windows | *Services*: **Kavach EDR agent** and **kavach-responder** are *Running* |
| Linux | `systemctl status wazuh-agent kavach-responder` shows both *active (running)* |
| macOS | `sudo launchctl print system/com.kavach.responder` shows *running*; `sudo /Library/Ossec/bin/wazuh-control status` |
| FreeBSD | `service wazuh-agent status`; `service kavach_responder status` |
| All | Your administrator sees the computer as **Active** in the console, in your location's group, within a few minutes |

## If something goes wrong

| Message or symptom | What to do |
|---|---|
| Exit code 2 / "Relay address and enrollment password are required" | Give both `/RELAY=` and `/PASSWORDFILE=` |
| "no --group given and the relay publishes no location" | The relay is not fully set up; tell the EDR administrator (or pass `/GROUP=` / `--group` with the location name) |
| "package damaged" | Download the file again from the relay |
| Installed, but the computer never appears in the console | Check ports 1514/1515 to the relay are open; on Windows see `C:\Program Files (x86)\ossec-agent\ossec.log`, on Linux `/var/ossec/logs/ossec.log` |
| Log says "Unable to verify server certificate" | The administrator must re-issue the SMS enrollment certificates for your relay (user manual, 3.4) |
| Exit code 1 on Windows | Send `C:\ProgramData\Kavach EDR\setup.log` to the EDR administrator |

## Upgrade

When the administrator announces a new version, run the newest file from the relay again with the same
command. It upgrades in place; the computer keeps its identity in the console.

## Remove

Removal is restricted: computers without the agent are reported as unmanaged. If the administrator asks you to
remove it:

Stop the agent **before** anything else: deleting a decoy file while it runs isolates the computer.

**Windows** (as administrator)

```powershell
Stop-Service WazuhSvc
Get-ChildItem C:\Users\*\Documents\*edr-decoy* -Force | Remove-Item -Force
Stop-Service kavach-responder; sc.exe delete kavach-responder
Remove-Item -Recurse -Force "C:\Program Files\Kavach EDR"
& "$env:WINDIR\Sysmon64.exe" -u
Unregister-ScheduledTask -TaskPath '\Kavach EDR\' -TaskName 'Defender update' -Confirm:$false
```

Then uninstall **Wazuh Agent** in *Settings › Apps* (or `msiexec /x wazuh-agent-<version>-1.msi /qn` with the
MSI from `http://<relay>:8080/wazuh-packages/`).

**Linux**

```sh
sudo systemctl stop wazuh-agent
sudo rm -f /root/*edr-decoy* /home/*/*edr-decoy* /srv/*edr-decoy* /opt/*edr-decoy* /etc/skel/*edr-decoy*
sudo systemctl disable --now kavach-responder
sudo rm -rf /etc/systemd/system/kavach-responder.service /usr/local/bin/kavach-responder /etc/kavach-responder
sudo apt-get remove --purge wazuh-agent      # or: sudo dnf remove wazuh-agent / sudo zypper remove wazuh-agent
```

Finally the administrator deletes the computer in the console (Agents › Remove).
