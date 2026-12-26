#!/bin/sh
# Install / upgrade the EDR agent stack on a Linux endpoint from its location relay (spec 2.5, 4.7, 4.9).
# Product and service names come from the bundle (edr-config/branding.json, set in deployment.yml).
#
#   install-edr-agent.sh --relay 10.101.1.5 --password-file /path/authd.pass \
#                        [--group LOCATION] [--standby-relay IP] [--sms IP] [--name HOST] [--containers]
#                        [--no-clamav] [--no-decoys] [--source DIR] [--dry-run]
# Normally run by the single-file package (<short>-edr-agent-linux-<arch>.run), which passes --source.
#
# Everything is fetched from http://<relay>:8080/ (the verified, published bundle): no internet,
# and packages are not pulled across the WAN once per endpoint. Supports RHEL/Rocky/Alma/Oracle
# 8-10, Ubuntu 20.04-24.04, Debian 11-13, SLES 12/15 (spec Table 4A). No reboot required.
set -eu
RELAY="" STANDBY="" SMS="" GROUP="" PASSFILE="" NAME="" CONTAINERS=0 CLAMAV=1 DECOYS=1 DRY=0 SOURCE=""
WAZUH_VERSION=${WAZUH_VERSION:-4.14.12}
VELO_VERSION=${VELO_VERSION:-0.77.4}

usage() { sed -n '2,12p' "$0"; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --relay) RELAY=$2; shift 2 ;;
    --standby-relay) STANDBY=$2; shift 2 ;;
    --sms) SMS=$2; shift 2 ;;
    --group) GROUP=$2; shift 2 ;;
    --password-file) PASSFILE=$2; shift 2 ;;
    --name) NAME=$2; shift 2 ;;
    --containers) CONTAINERS=1; shift ;;
    --no-decoys) DECOYS=0; shift ;;
    --no-clamav) CLAMAV=0; shift ;;
    --source) SOURCE=$2; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown option $1" >&2; usage ;;
  esac
done
[ -n "$RELAY" ] && [ -n "$PASSFILE" ] || usage
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
BASE="http://$RELAY:8080"
run() { if [ "$DRY" -eq 1 ]; then echo "+ $*"; else "$@"; fi; }
PRODUCT="EDR" SHORT="edr"
log() { echo "[$PRODUCT install] $*"; }

# shellcheck source=/dev/null
. /etc/os-release
case "$ID $ID_LIKE" in
  *debian*|*ubuntu*) FAM=deb ;;
  *rhel*|*fedora*|*centos*) FAM=rpm ;;
  *suse*) FAM=suse ;;
  *) echo "unsupported distribution: $ID" >&2; exit 1 ;;
esac
ARCH=$(uname -m)
# Velociraptor: static (musl) build on x86-64; Velocidex publishes no musl build for ARM64
case "$ARCH" in x86_64) DEB_ARCH=amd64; RPM_ARCH=x86_64; VELO_FILE=linux-amd64-musl ;;
                aarch64) DEB_ARCH=arm64; RPM_ARCH=aarch64; VELO_FILE=linux-arm64 ;;
                *) echo "unsupported architecture $ARCH" >&2; exit 1 ;; esac

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# The relay serves the signed manifest of the published bundle; every bundle file fetched
# below is checked against it (region files under region/ are installed by Ansible on the relay).
MANIFEST="$TMP/manifest.json"
if [ -n "$SOURCE" ]; then
  # single-file package: components and their checksum manifest are embedded (checked on extraction)
  MANIFEST="$SOURCE/manifest.json"
elif [ "$DRY" -eq 0 ]; then
  curl -fsS -o "$MANIFEST" "$BASE/manifest.json"
  curl -fsS -o "$MANIFEST.asc" "$BASE/manifest.json.asc"
  curl -fsS -o "$TMP/trust.gpg" "$BASE/region/edr-signing.gpg"
  if command -v gpgv >/dev/null 2>&1; then
    gpgv --keyring "$TMP/trust.gpg" "$MANIFEST.asc" "$MANIFEST" 2>/dev/null || { echo "bundle manifest signature invalid" >&2; exit 1; }
  else
    log "WARNING: gpgv not installed - manifest signature not checked (file hashes still are)"
  fi
fi

# A package built without the deployment's root CA (a public reference build) takes it from the relay,
# checked against the relay's signed bundle manifest - the same check as without a package.
relay_verified() { # relay_verified <relative-url> <dest>
  run curl -fsS --retry 5 --retry-delay 10 -o "$2" "$BASE/$1"
  [ "$DRY" -eq 1 ] && return 0
  rm_="$TMP/relay-manifest.json"
  if ! { curl -fsS -o "$rm_" "$BASE/manifest.json" && curl -fsS -o "$rm_.asc" "$BASE/manifest.json.asc" \
         && curl -fsS -o "$TMP/relay-trust.gpg" "$BASE/region/edr-signing.gpg"; }; then
    echo "relay manifest not available" >&2; exit 1
  fi
  if command -v gpgv >/dev/null 2>&1; then
    gpgv --keyring "$TMP/relay-trust.gpg" "$rm_.asc" "$rm_" 2>/dev/null || { echo "bundle manifest signature invalid" >&2; exit 1; }
  fi
  want=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["files"].get("payload/"+sys.argv[2],{}).get("sha256",""))' "$rm_" "$1" 2>/dev/null || true)
  [ -n "$want" ] && [ "$(sha256sum "$2" | cut -d' ' -f1)" = "$want" ] || { echo "checksum mismatch for $1 from the relay" >&2; exit 1; }
}

fetch() { # fetch <relative-url> <dest>; bundle files must match the signed manifest
  case "$1" in
    region/*) run curl -fsS --retry 5 --retry-delay 10 -o "$2" "$BASE/$1" ;;   # per-location files: always the relay
    *) if [ -n "$SOURCE" ]; then
         if [ ! -f "$SOURCE/payload/$1" ] && [ "$1" = edr-config/root-ca.pem ]; then
           log "root CA not in the package: taking it from the relay"; relay_verified "$1" "$2"; return 0
         fi
         [ -f "$SOURCE/payload/$1" ] || { echo "$1 is not in the package" >&2; exit 1; }
         run cp "$SOURCE/payload/$1" "$2"
       else run curl -fsS --retry 5 --retry-delay 10 -o "$2" "$BASE/$1"; fi ;;
  esac
  [ "$DRY" -eq 1 ] && return 0
  case "$1" in region/*) return 0 ;; esac
  [ -n "$SOURCE" ] && return 0          # package files were checksum-verified when the package was extracted
  want=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["files"].get("payload/"+sys.argv[2],{}).get("sha256",""))' "$MANIFEST" "$1" 2>/dev/null || true)
  [ -n "$want" ] || { echo "$1 is not part of the signed bundle" >&2; exit 1; }
  got=$(sha256sum "$2" | cut -d' ' -f1)
  [ "$got" = "$want" ] || { echo "checksum mismatch for $1" >&2; exit 1; }
}

# Product branding from the signed bundle (older bundles have none: the defaults stay)
BRANDF=""
if [ -n "$SOURCE" ] && [ -f "$SOURCE/payload/edr-config/branding.json" ]; then
  BRANDF="$SOURCE/payload/edr-config/branding.json"
elif [ "$DRY" -eq 0 ] && [ -z "$SOURCE" ] && python3 -c 'import json,sys; sys.exit("payload/edr-config/branding.json" not in json.load(open(sys.argv[1]))["files"])' "$MANIFEST" 2>/dev/null; then
  fetch edr-config/branding.json "$TMP/branding.json"; BRANDF="$TMP/branding.json"
fi
if [ -n "$BRANDF" ]; then
  brand() { sed -n "s/^ *\"$1\": *\"\([^\"]*\)\".*/\1/p" "$BRANDF"; }
  PRODUCT=$(brand product_name); SHORT=$(brand short_name)
fi
case "$SHORT" in ""|*[!a-z0-9]*) SHORT=edr ;; esac
[ -n "$PRODUCT" ] || PRODUCT=EDR
RESPONDER="$SHORT-responder"           # response and forensics agent (Velociraptor client)

# Location group (and standby relay) published by the relay: region/location.json
if [ -z "$GROUP" ] || [ -z "$STANDBY" ]; then
  if [ "$DRY" -eq 0 ] && curl -fsS -o "$TMP/location.json" "$BASE/region/location.json" 2>/dev/null; then
    loc() { sed -n "s/^ *\"$1\": *\"\([^\"]*\)\".*/\1/p" "$TMP/location.json"; }
    [ -n "$GROUP" ] || GROUP=$(loc group)
    [ -n "$STANDBY" ] || STANDBY=$(loc standby_relay)
  fi
  [ -n "$GROUP" ] || [ "$DRY" -eq 1 ] || { echo "no --group given and the relay publishes no location" >&2; exit 1; }
fi
log "relay $RELAY, location group ${GROUP:-(from relay)}"

log "agent $WAZUH_VERSION ($FAM/$ARCH) from ${SOURCE:+the package}${SOURCE:-relay $RELAY}"
if [ "$FAM" = deb ]; then
  fetch "wazuh-packages/wazuh-agent_${WAZUH_VERSION}-1_${DEB_ARCH}.deb" "$TMP/agent.deb"
  run env WAZUH_MANAGER="$RELAY" apt-get install -y "$TMP/agent.deb"
else
  fetch "wazuh-packages/wazuh-agent-${WAZUH_VERSION}-1.${RPM_ARCH}.rpm" "$TMP/agent.rpm"
  run rpm --import "$BASE/wazuh-packages/GPG-KEY-WAZUH" 2>/dev/null || true
  if [ "$FAM" = rpm ]; then run env WAZUH_MANAGER="$RELAY" dnf install -y "$TMP/agent.rpm"
  else run env WAZUH_MANAGER="$RELAY" zypper --non-interactive install "$TMP/agent.rpm"; fi
fi

log "agent configuration (relay -> standby -> SMS failover)"
SERVERS="$RELAY"; [ -n "$STANDBY" ] && SERVERS="$SERVERS $STANDBY"; [ -n "$SMS" ] && SERVERS="$SERVERS $SMS"
fetch "edr-config/root-ca.pem" "$TMP/root-ca.pem"
if [ "$DRY" -eq 0 ]; then
  {
    echo "<ossec_config>"
    echo "  <client>"
    for s in $SERVERS; do
      printf '    <server><address>%s</address><port>1514</port><protocol>tcp</protocol><max_retries>5</max_retries><retry_interval>10</retry_interval></server>\n' "$s"
    done
    echo "    <notify_time>60</notify_time><time-reconnect>300</time-reconnect><auto_restart>yes</auto_restart><crypto_method>aes</crypto_method>"
    echo "    <enrollment><enabled>yes</enabled><manager_address>$RELAY</manager_address><port>1515</port>"
    [ -n "$NAME" ] && echo "      <agent_name>$NAME</agent_name>"
    echo "      <groups>$GROUP</groups><authorization_pass_path>/var/ossec/etc/authd.pass</authorization_pass_path>"
    echo "      <server_ca_path>/var/ossec/etc/root-ca.pem</server_ca_path></enrollment>"
    echo "  </client>"
    echo "  <client_buffer><disabled>no</disabled><queue_size>20000</queue_size><events_per_second>100</events_per_second></client_buffer>"
    echo "  <active-response><disabled>no</disabled><ca_store>etc/wpk_root.pem</ca_store><ca_verification>yes</ca_verification></active-response>"
    echo "  <localfile><log_format>syslog</log_format><location>/var/log/edr-selftest.log</location></localfile>"
    echo "  <localfile><log_format>syslog</log_format><location>/var/ossec/logs/active-responses.log</location></localfile>"
    echo "</ossec_config>"
  } > /var/ossec/etc/ossec.conf
  install -m 0640 -o root -g wazuh "$PASSFILE" /var/ossec/etc/authd.pass
  install -m 0644 "$TMP/root-ca.pem" /var/ossec/etc/root-ca.pem
  touch /var/log/edr-selftest.log
fi

log "active-response scripts"
for f in isolate-host edr-response; do
  fetch "edr-config/active-response/$f" "$TMP/$f"
  run install -m 0750 -o root -g wazuh "$TMP/$f" "/var/ossec/active-response/bin/$f"
done
run sh -c 'command -v nft >/dev/null 2>&1 || command -v iptables >/dev/null 2>&1' || log "WARNING: neither nftables nor iptables found - isolation will fail"

log "auditd rules"
if command -v auditctl >/dev/null 2>&1; then
  fetch "edr-config/auditd/edr.rules" "$TMP/edr.rules"
  run install -m 0640 "$TMP/edr.rules" /etc/audit/rules.d/50-edr.rules
  run augenrules --load || true
fi

log "response agent ($RESPONDER)"
fetch "velociraptor/velociraptor-v${VELO_VERSION}-${VELO_FILE}" "$TMP/velociraptor"
run install -m 0755 "$TMP/velociraptor" "/usr/local/bin/$RESPONDER"
fetch "region/velociraptor/client.config.yaml" "$TMP/client.config.yaml"
run mkdir -p "/etc/$RESPONDER"
if [ "$DRY" -eq 0 ]; then
  # replace the unbranded unit of earlier installs; the client keeps its identity (writeback file)
  if [ -f /etc/systemd/system/velociraptor-client.service ] && [ "$RESPONDER" != velociraptor-client ]; then
    systemctl disable --now velociraptor-client 2>/dev/null || true
    rm -f /etc/systemd/system/velociraptor-client.service
  fi
  sed "s/RELAY_ADDRESS/$RELAY/g" "$TMP/client.config.yaml" > "/etc/$RESPONDER/client.config.yaml"
  chmod 0600 "/etc/$RESPONDER/client.config.yaml"
  cat > "/etc/systemd/system/$RESPONDER.service" <<UNIT
[Unit]
Description=$PRODUCT response agent
After=network-online.target
[Service]
ExecStart=/usr/local/bin/$RESPONDER --config /etc/$RESPONDER/client.config.yaml client --quiet
Restart=always
RestartSec=30
Nice=10
[Install]
WantedBy=multi-user.target
UNIT
fi

if [ "$CLAMAV" -eq 1 ]; then
  log "ClamAV (distribution package from the internal mirror) with relay private mirror"
  if [ "$FAM" = deb ]; then run apt-get install -y clamav clamav-daemon
  elif [ "$FAM" = rpm ]; then run dnf install -y clamav clamd clamav-update
  else run zypper --non-interactive install clamav; fi
  if [ "$DRY" -eq 0 ]; then
    CONF=/etc/clamav; [ -d /etc/clamd.d ] && CONF=/etc
    fetch "edr-config/clamav/freshclam.conf" "$TMP/freshclam.conf"
    sed "s/RELAY_ADDRESS/$RELAY/g" "$TMP/freshclam.conf" > "$CONF/freshclam.conf"
  fi
fi

if [ "$CONTAINERS" -eq 1 ]; then
  log "Falco (container host)"
  if [ "$FAM" = deb ]; then fetch "falco/falco-${FALCO_VERSION:-0.45.2}-${RPM_ARCH}.deb" "$TMP/falco.deb"; run apt-get install -y "$TMP/falco.deb"
  else fetch "falco/falco-${FALCO_VERSION:-0.45.2}-${RPM_ARCH}.rpm" "$TMP/falco.rpm"; run dnf install -y "$TMP/falco.rpm"; fi
  run mkdir -p /etc/falco/config.d /var/log/falco
  fetch "edr-config/falco/falco.edr.yaml" "$TMP/falco.edr.yaml"
  run install -m 0644 "$TMP/falco.edr.yaml" /etc/falco/config.d/falco.edr.yaml
  run systemctl enable --now falco-modern-bpf.service || run systemctl enable --now falco
fi

# Ransomware decoys: files the agent watches in real time (policy key decoys.enabled); changing,
# deleting or renaming one isolates the endpoint (rules 100310/100311). Owned like their folder so a
# process running as that user can reach them. /etc/skel gives new users their own. Created once,
# never rewritten (that would trigger them). Names kept in step with edrctl policy.py (DECOY_NAMES).
place_decoys() {
  for d in "$@"; do
    [ -d "$d" ] || continue
    owner=$(stat -c %u:%g "$d" 2>/dev/null || stat -f %u:%g "$d")
    for f in '!0000-edr-decoy.docx' '!0000-edr-decoy.pdf' 'zzzz-edr-decoy.xlsx'; do
      [ -e "$d/$f" ] && continue
      if [ "$DRY" -eq 1 ]; then echo "+ decoy $d/$f"; continue; fi
      case "$f" in
        *.pdf) printf '%%PDF-1.7\n%%\342\343\317\323\n' ;;
        *) printf 'PK\003\004\024\000\006\000' ;;
      esac > "$d/$f"
      head -c 24576 /dev/urandom >> "$d/$f"
      chown "$owner" "$d/$f"; chmod 0644 "$d/$f"
    done
  done
}
if [ "$DECOYS" -eq 1 ]; then
  log "ransomware decoys"
  place_decoys /root /srv /opt /etc/skel /home/*
fi

log "starting services"
if [ "$DRY" -eq 0 ]; then   # show the product name for the agent service; its internal name stays wazuh-agent
  mkdir -p /etc/systemd/system/wazuh-agent.service.d
  printf '[Unit]\nDescription=%s agent\n' "$PRODUCT" > /etc/systemd/system/wazuh-agent.service.d/10-product.conf
fi
run systemctl daemon-reload
run systemctl enable --now wazuh-agent
run systemctl enable --now "$RESPONDER"
[ "$CLAMAV" -eq 1 ] && { run systemctl enable --now clamav-freshclam 2>/dev/null || true; run systemctl enable --now clamav-daemon clamd@scan 2>/dev/null || true; }
log "done - verify with: /var/ossec/bin/wazuh-control status"
