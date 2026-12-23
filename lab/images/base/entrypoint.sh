#!/bin/sh
# Role-based start-up for lab infrastructure nodes: ROLE=repo | relay | tunnel
set -eu
iface_for() { ip -o -4 addr show | awk -v ip="$1" '$4 ~ "^"ip"/" {print $2}'; }

setup_ssh_client() {
  mkdir -p /home/edr/.ssh
  cp /lab/ssh/id_ed25519 /home/edr/.ssh/id_ed25519
  cp /lab/ssh/known_hosts /home/edr/.ssh/known_hosts
  chown -R edr:edr /home/edr/.ssh && chmod 700 /home/edr/.ssh && chmod 600 /home/edr/.ssh/id_ed25519
}

repo_dirs() {
  mkdir -p /srv/edr-repo/trust
  cp /lab/trust/edr-signing.gpg /srv/edr-repo/trust/edr-signing.gpg 2>/dev/null || true
  chown -R edr:edr /srv/edr-repo
}

case "${ROLE:?}" in
  repo)
    repo_dirs; setup_ssh_client
    mkdir -p /run/sshd /home/edr/.ssh
    cp /lab/ssh/id_ed25519.pub /home/edr/.ssh/authorized_keys
    chown -R edr:edr /home/edr/.ssh; chmod 600 /home/edr/.ssh/authorized_keys
    cp "/lab/ssh/hostkey-$(hostname)" /etc/ssh/ssh_host_ed25519_key; chmod 600 /etc/ssh/ssh_host_ed25519_key
    cat > /etc/ssh/sshd_config.d/edr.conf <<CFG
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication no
PermitRootLogin no
AllowUsers edr
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp384
CFG
    exec /usr/sbin/sshd -D -e ;;
  relay)
    repo_dirs; setup_ssh_client
    mkdir -p /certs
    cp /lab/pki/relay-loc01.bundle.pem /lab/pki/root-ca.pem /certs/
    chmod 600 /certs/relay-loc01.bundle.pem
    cp /lab/relay/nginx.conf /etc/nginx/sites-enabled/default
    nginx
    haproxy -f /lab/relay/haproxy.cfg -D
    WAN=$(iface_for "$RELAY_WAN_IP")
    edrctl shaper render-relay --iface "$WAN" --cap-kbps "${EDR_CAP_KBPS:-32}" > /etc/edr-shaper.sh
    sh /etc/edr-shaper.sh
    echo "relay up: WAN $WAN shaped to ${EDR_CAP_KBPS:-32} kbit/s"
    exec tail -F /var/log/nginx/error.log ;;
  tunnel)
    mkdir -p /certs
    cat "/lab/pki/$SMS_NAME.pem" "/lab/pki/$SMS_NAME-key.pem" > /certs/tunnel.bundle.pem
    cp /lab/pki/root-ca.pem /certs/root-ca.pem
    if [ -n "${SMS_SHAPER_LOCATIONS:-}" ]; then
      WAN=$(iface_for "$SMS_WAN_IP")
      printf '%s\n' "$SMS_SHAPER_LOCATIONS" > /etc/edr-locations.yml
      edrctl shaper render-sms --iface "$WAN" --locations /etc/edr-locations.yml > /etc/edr-shaper.sh
      sh /etc/edr-shaper.sh && echo "SMS shaper applied on $WAN"
    fi
    exec haproxy -f "/lab/$SMS_NAME/haproxy.cfg" -db ;;
  *) echo "unknown ROLE $ROLE"; exit 2 ;;
esac
