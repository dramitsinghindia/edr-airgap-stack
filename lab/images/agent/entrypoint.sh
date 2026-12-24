#!/bin/sh
# Lab endpoint start-up: same file layout as agents/linux/install-edr-agent.sh produces.
set -eu
NAME=$(hostname)
cp "/lab/$NAME/ossec.conf" /var/ossec/etc/ossec.conf
cp /lab/authd.pass /var/ossec/etc/authd.pass
cp /lab/pki/root-ca.pem /var/ossec/etc/root-ca.pem
for f in isolate-host edr-response; do install -m 0750 -o root -g wazuh "/lab/active-response/$f" /var/ossec/active-response/bin/; done
chown root:wazuh /var/ossec/etc/ossec.conf /var/ossec/etc/authd.pass /var/ossec/etc/root-ca.pem
chmod 0640 /var/ossec/etc/authd.pass
touch /var/log/edr-selftest.log
mkdir -p /srv/www /srv/data && echo "peer-$NAME" > /srv/www/index.html
python3 -m http.server 8081 --bind 0.0.0.0 --directory /srv/www >/dev/null 2>&1 &
# ransomware decoys, as agents/linux/install-edr-agent.sh places them (before the agent starts, so
# they are in its baseline)
for d in /root /srv; do
  for f in '!0000-edr-decoy.docx' '!0000-edr-decoy.pdf' 'zzzz-edr-decoy.xlsx'; do
    [ -e "$d/$f" ] || { printf 'PK\003\004' > "$d/$f"; head -c 24576 /dev/urandom >> "$d/$f"; }
  done
done
/var/ossec/bin/wazuh-control start
# Velociraptor client: config is published by the regional server on first start
( while [ ! -s /velo/client.config.yaml ]; do sleep 5; done
  exec velociraptor --config /velo/client.config.yaml client -v >/var/log/velociraptor-client.log 2>&1 ) &
exec tail -F /var/ossec/logs/ossec.log
