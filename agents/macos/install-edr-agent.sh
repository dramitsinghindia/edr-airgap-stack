#!/bin/sh
# macOS 14 Sonoma / 15 Sequoia / 26 Tahoe endpoint install from the location relay (spec 4A.8).
#   sudo ./install-edr-agent.sh --relay IP --group GROUP --password-file FILE [--standby-relay IP]
# Wazuh agent (.pkg, Apple-notarised), Velociraptor client (launchd), isolation via pf anchor.
# NGAV on macOS is Apple XProtect (built in, updated through the purchaser's macOS update process);
# ClamAV can be added from the internal mirror if a second engine is required.
# Deploy at scale with the purchaser's MDM; grant Full Disk Access to wazuh-agent and velociraptor
# through an MDM PPPC profile (see docs/deployment-runbook.md).
set -eu
RELAY="" STANDBY="" GROUP="" PASSFILE="" VELO_VERSION=${VELO_VERSION:-0.77.4} WAZUH_VERSION=${WAZUH_VERSION:-4.14.12}
while [ $# -gt 0 ]; do
  case "$1" in
    --relay) RELAY=$2; shift 2 ;; --standby-relay) STANDBY=$2; shift 2 ;;
    --group) GROUP=$2; shift 2 ;; --password-file) PASSFILE=$2; shift 2 ;;
    *) sed -n '2,9p' "$0"; exit 2 ;;
  esac
done
[ -n "$RELAY" ] && [ -n "$GROUP" ] && [ -n "$PASSFILE" ] || { sed -n '2,9p' "$0"; exit 2; }
BASE="http://$RELAY:8080"
if [ "$(uname -m)" = arm64 ]; then PKG=arm64; VA=arm64; else PKG=intel64; VA=amd64; fi
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

curl -fsS -o "$TMP/wazuh-agent.pkg" "$BASE/wazuh-packages/wazuh-agent-${WAZUH_VERSION}-1.${PKG}.pkg"
pkgutil --check-signature "$TMP/wazuh-agent.pkg" | grep -q "signed by a developer certificate issued by Apple" || { echo "package signature check failed" >&2; exit 1; }
echo "WAZUH_MANAGER='$RELAY' WAZUH_AGENT_GROUP='$GROUP'" > /tmp/wazuh_envs
installer -pkg "$TMP/wazuh-agent.pkg" -target /
rm -f /tmp/wazuh_envs

D=/Library/Ossec
{
  echo "<ossec_config><client>"
  for s in $RELAY $STANDBY; do echo "  <server><address>$s</address><port>1514</port><protocol>tcp</protocol></server>"; done
  echo "  <notify_time>60</notify_time><time-reconnect>300</time-reconnect><crypto_method>aes</crypto_method>"
  echo "  <enrollment><enabled>yes</enabled><manager_address>$RELAY</manager_address><groups>$GROUP</groups>"
  echo "    <authorization_pass_path>etc/authd.pass</authorization_pass_path><server_ca_path>$D/etc/root-ca.pem</server_ca_path></enrollment>"
  echo "</client>"
  echo "<client_buffer><disabled>no</disabled><queue_size>20000</queue_size><events_per_second>100</events_per_second></client_buffer>"
  echo "<localfile><log_format>syslog</log_format><location>$D/logs/active-responses.log</location></localfile>"
  echo "</ossec_config>"
} > "$D/etc/ossec.conf"
install -m 0640 "$PASSFILE" "$D/etc/authd.pass"
curl -fsS -o "$D/etc/root-ca.pem" "$BASE/edr-config/root-ca.pem"
for f in isolate-host edr-response; do
  curl -fsS -o "$D/active-response/bin/$f" "$BASE/edr-config/active-response/$f"; chmod 0750 "$D/active-response/bin/$f"
done
grep -q 'anchor "edr_isolation"' /etc/pf.conf || echo 'anchor "edr_isolation"' >> /etc/pf.conf

curl -fsS -o /usr/local/bin/velociraptor "$BASE/velociraptor/velociraptor-v${VELO_VERSION}-darwin-${VA}"
chmod 0755 /usr/local/bin/velociraptor
mkdir -p /usr/local/etc/velociraptor
curl -fsS "$BASE/region/velociraptor/client.config.yaml" | sed "s/RELAY_ADDRESS/$RELAY/g" > /usr/local/etc/velociraptor/client.config.yaml
chmod 0600 /usr/local/etc/velociraptor/client.config.yaml
cat > /Library/LaunchDaemons/com.edr.velociraptor.plist <<'PL'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.edr.velociraptor</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/bin/velociraptor</string><string>--config</string>
    <string>/usr/local/etc/velociraptor/client.config.yaml</string><string>client</string><string>--quiet</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
PL
launchctl bootstrap system /Library/LaunchDaemons/com.edr.velociraptor.plist 2>/dev/null || launchctl load -w /Library/LaunchDaemons/com.edr.velociraptor.plist
"$D/bin/wazuh-control" restart
echo "[edr-install] done"
