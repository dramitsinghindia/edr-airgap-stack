#!/bin/sh
# FreeBSD 13.x / 14.x endpoint install from the location relay (spec Table 4A row 4A.9: Core capability).
#   install-edr-agent.sh --relay IP --group GROUP --password-file FILE [--standby-relay IP] [--dry-run]
# Wazuh agent comes from the FreeBSD package security/wazuh-agent served by the purchaser's internal
# pkg mirror (or a .pkg file in the bundle under freebsd/); Velociraptor from the bundle (static
# freebsd-amd64 build); ClamAV from the internal pkg mirror. Isolation uses the pf anchor "edr_isolation".
set -eu
RELAY="" STANDBY="" GROUP="" PASSFILE="" DRY=0 VELO_VERSION=${VELO_VERSION:-0.77.4}
while [ $# -gt 0 ]; do
  case "$1" in
    --relay) RELAY=$2; shift 2 ;; --standby-relay) STANDBY=$2; shift 2 ;;
    --group) GROUP=$2; shift 2 ;; --password-file) PASSFILE=$2; shift 2 ;;
    --dry-run) DRY=1; shift ;; *) sed -n '2,7p' "$0"; exit 2 ;;
  esac
done
[ -n "$RELAY" ] && [ -n "$GROUP" ] && [ -n "$PASSFILE" ] || { sed -n '2,7p' "$0"; exit 2; }
BASE="http://$RELAY:8080"
run() { if [ "$DRY" -eq 1 ]; then echo "+ $*"; else "$@"; fi; }

# Product branding from the bundle (deployment.yml -> edr-config/branding.json); defaults otherwise
PRODUCT="EDR" SHORT="edr"
BRAND=$(mktemp); trap 'rm -f "$BRAND"' EXIT
if fetch -qo "$BRAND" "$BASE/edr-config/branding.json" 2>/dev/null; then
  brand() { sed -n "s/^ *\"$1\": *\"\([^\"]*\)\".*/\1/p" "$BRAND"; }
  PRODUCT=$(brand product_name); SHORT=$(brand short_name)
fi
case "$SHORT" in ""|*[!a-z0-9]*) SHORT=edr ;; esac
[ -n "$PRODUCT" ] || PRODUCT=EDR
RESPONDER="$SHORT-responder"; RC="${SHORT}_responder"     # rc.d names cannot contain '-'

if fetch -qo /dev/null "$BASE/freebsd/" 2>/dev/null; then
  run pkg add "$BASE/freebsd/wazuh-agent.pkg"
else
  run pkg install -y wazuh-agent
fi
run pkg install -y clamav

if [ "$DRY" -eq 0 ]; then
  SERVERS="$RELAY $STANDBY"
  {
    echo "<ossec_config><client>"
    for s in $SERVERS; do echo "  <server><address>$s</address><port>1514</port><protocol>tcp</protocol></server>"; done
    echo "  <notify_time>60</notify_time><time-reconnect>300</time-reconnect><crypto_method>aes</crypto_method>"
    echo "  <enrollment><enabled>yes</enabled><manager_address>$RELAY</manager_address><groups>$GROUP</groups>"
    echo "    <authorization_pass_path>/var/ossec/etc/authd.pass</authorization_pass_path>"
    echo "    <server_ca_path>/var/ossec/etc/root-ca.pem</server_ca_path></enrollment>"
    echo "</client>"
    echo "<client_buffer><disabled>no</disabled><queue_size>20000</queue_size><events_per_second>100</events_per_second></client_buffer>"
    echo "<localfile><log_format>syslog</log_format><location>/var/log/clamav/clamd.log</location></localfile>"
    echo "<localfile><log_format>syslog</log_format><location>/var/log/auth.log</location></localfile>"
    echo "<localfile><log_format>syslog</log_format><location>/var/ossec/logs/active-responses.log</location></localfile>"
    echo "</ossec_config>"
  } > /var/ossec/etc/ossec.conf
  install -m 0640 "$PASSFILE" /var/ossec/etc/authd.pass
  fetch -qo /var/ossec/etc/root-ca.pem "$BASE/edr-config/root-ca.pem"
  for f in isolate-host edr-response; do fetch -qo "/var/ossec/active-response/bin/$f" "$BASE/edr-config/active-response/$f"; chmod 0750 "/var/ossec/active-response/bin/$f"; done
  # pf anchor used by isolate-host
  grep -q 'anchor "edr_isolation"' /etc/pf.conf 2>/dev/null || echo 'anchor "edr_isolation"' >> /etc/pf.conf
  sysrc pf_enable=YES >/dev/null
  # response agent (Velociraptor client), named after the product; replaces the unbranded service
  if [ -f /usr/local/etc/rc.d/velociraptor ]; then
    service velociraptor stop 2>/dev/null || true
    sysrc -x velociraptor_enable 2>/dev/null || true
    rm -f /usr/local/etc/rc.d/velociraptor
  fi
  fetch -qo "/usr/local/bin/$RESPONDER" "$BASE/velociraptor/velociraptor-v${VELO_VERSION}-freebsd-amd64"
  chmod 0755 "/usr/local/bin/$RESPONDER"
  mkdir -p "/usr/local/etc/$RESPONDER"
  fetch -qo - "$BASE/region/velociraptor/client.config.yaml" | sed "s/RELAY_ADDRESS/$RELAY/g" > "/usr/local/etc/$RESPONDER/client.config.yaml"
  chmod 0600 "/usr/local/etc/$RESPONDER/client.config.yaml"
  cat > "/usr/local/etc/rc.d/$RC" <<RCFILE
#!/bin/sh
# PROVIDE: $RC
# REQUIRE: NETWORKING
# $PRODUCT response agent
. /etc/rc.subr
name=$RC
rcvar=${RC}_enable
command=/usr/sbin/daemon
command_args="-r -P /var/run/$RESPONDER.pid /usr/local/bin/$RESPONDER --config /usr/local/etc/$RESPONDER/client.config.yaml client --quiet"
pidfile=/var/run/$RESPONDER.pid
load_rc_config \$name
run_rc_command "\$1"
RCFILE
  chmod 0555 "/usr/local/etc/rc.d/$RC"
  fetch -qo - "$BASE/edr-config/clamav/freshclam.conf" | sed "s/RELAY_ADDRESS/$RELAY/g" > /usr/local/etc/freshclam.conf
fi
run sysrc wazuh_agent_enable=YES "${RC}_enable=YES" clamav_clamd_enable=YES clamav_freshclam_enable=YES
run service pf start
run service wazuh-agent start
run service "$RC" start
run service clamav_freshclam start
run service clamav_clamd start
echo "[edr-install] done"
