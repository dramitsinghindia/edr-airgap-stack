#!/bin/sh
# Internal PKI for the EDR stack (spec 2.27, 8.13). Uses only openssl; run on an offline admin host.
#
#   edr-pki.sh init  <dir> [ca-days]                 create the root CA (RSA 4096, 10 years by default)
#   edr-pki.sh issue <dir> <name> <server|client|both> [days] [SAN ...]
#                                                    issue a leaf cert (RSA 3072, PKCS#8 key)
#   edr-pki.sh dn    <name>                          print the subject DN (for OpenSearch nodes_dn)
#
# Outputs per leaf: <name>.pem, <name>-key.pem, <name>.bundle.pem (cert+key, for HAProxy)
# SANs: "DNS:host" or "IP:1.2.3.4"; the name itself is always added as a DNS SAN.
# To use the purchaser's own CA instead, place its cert/key as <dir>/root-ca.pem / root-ca-key.pem.
set -eu
ORG=${EDR_PKI_ORG:-EDR}
OU=${EDR_PKI_OU:-EDR}
C=${EDR_PKI_C:-IN}

subj() { printf '/C=%s/O=%s/OU=%s/CN=%s' "$C" "$ORG" "$OU" "$1"; }
dn() { printf 'CN=%s,OU=%s,O=%s,C=%s\n' "$1" "$OU" "$ORG" "$C"; }

cmd=${1:-}
case "$cmd" in
  init)
    dir=$2; days=${3:-3650}
    mkdir -p "$dir"; chmod 700 "$dir"
    if [ -f "$dir/root-ca.pem" ]; then echo "CA already exists in $dir"; exit 0; fi
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$dir/root-ca-key.pem" 2>/dev/null
    openssl req -x509 -new -key "$dir/root-ca-key.pem" -sha384 -days "$days" -subj "$(subj "EDR Root CA")" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$dir/root-ca.pem"
    chmod 600 "$dir/root-ca-key.pem"
    echo "created $dir/root-ca.pem"
    ;;
  issue)
    dir=$2; name=$3; kind=$4; days=${5:-825}
    shift 4; [ $# -gt 0 ] && shift
    case "$kind" in
      server) eku=serverAuth ;; client) eku=clientAuth ;; both) eku=serverAuth,clientAuth ;;
      *) echo "kind must be server|client|both" >&2; exit 2 ;;
    esac
    case "$name" in *[!A-Za-z0-9._-]*) echo "bad name" >&2; exit 2 ;; esac
    san="DNS:$name"
    for s in "$@"; do san="$san,$s"; done
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$dir/$name-key.pem" 2>/dev/null
    chmod 600 "$dir/$name-key.pem"
    openssl req -new -key "$dir/$name-key.pem" -subj "$(subj "$name")" -out "$tmp/req.csr"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
      "$eku" "$san" > "$tmp/ext.cnf"
    openssl x509 -req -in "$tmp/req.csr" -CA "$dir/root-ca.pem" -CAkey "$dir/root-ca-key.pem" -CAcreateserial \
      -sha384 -days "$days" -extfile "$tmp/ext.cnf" -out "$dir/$name.pem" 2>/dev/null
    cat "$dir/$name.pem" "$dir/$name-key.pem" > "$dir/$name.bundle.pem"
    chmod 600 "$dir/$name.bundle.pem"
    echo "issued $dir/$name.pem ($kind, $san)"
    ;;
  dn) dn "$2" ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
