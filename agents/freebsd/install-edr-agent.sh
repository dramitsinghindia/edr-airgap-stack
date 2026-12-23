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
  # Velociraptor client
  fetch -qo /usr/local/bin/velociraptor "$BASE/velociraptor/velociraptor-v${VELO_VERSION}-freebsd-amd64"
  chmod 0755 /usr/local/bin/velociraptor
  mkdir -p /usr/local/etc/velociraptor
  fetch -qo - "$BASE/region/velociraptor/client.config.yaml" | sed "s/RELAY_ADDRESS/$RELAY/g" > /usr/local/etc/velociraptor/client.config.yaml
  chmod 0600 /usr/local/etc/velociraptor/client.config.yaml
  cat > /usr/local/etc/rc.d/velociraptor <<'RC'
#!/bin/sh
# PROVIDE: velociraptor
# REQUIRE: NETWORKING
. /etc/rc.subr
name=velociraptor
rcvar=velociraptor_enable
command=/usr/sbin/daemon
command_args="-r -P /var/run/velociraptor.pid /usr/local/bin/velociraptor --config /usr/local/etc/velociraptor/client.config.yaml client --quiet"
pidfile=/var/run/velociraptor.pid
load_rc_config $name
run_rc_command "$1"
RC
  chmod 0555 /usr/local/etc/rc.d/velociraptor
  fetch -qo - "$BASE/edr-config/clamav/freshclam.conf" | sed "s/RELAY_ADDRESS/$RELAY/g" > /usr/local/etc/freshclam.conf
fi
run sysrc wazuh_agent_enable=YES velociraptor_enable=YES clamav_clamd_enable=YES clamav_freshclam_enable=YES
run service pf start
run service wazuh-agent start
run service velociraptor start
run service clamav_freshclam start
run service clamav_clamd start
echo "[edr-install] done"
