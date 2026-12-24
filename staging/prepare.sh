#!/bin/sh
# Assemble repository content for the next bundle (run on the staging machine from the repo root):
#   build/edr-config/  configs endpoints and relays need (placeholders: RELAY_ADDRESS)
#   build/ioc/         Wazuh CDB lists + Velociraptor sweep CSV from feeds in staging/feeds/
#   build/edrctl/      edrctl wheel and its dependencies for offline pip installs
set -eu
cd "$(dirname "$0")/.."
OUT=build
rm -rf "$OUT/edr-config" "$OUT/ioc" "$OUT/edrctl"
mkdir -p "$OUT/edr-config/active-response" "$OUT/edr-config/auditd" "$OUT/edr-config/sysmon" \
         "$OUT/edr-config/clamav" "$OUT/edr-config/falco" "$OUT/ioc" "$OUT/edrctl"

cp configs/wazuh/active-response/* "$OUT/edr-config/active-response/"
cp configs/auditd/edr.rules "$OUT/edr-config/auditd/"
cp configs/sysmon/sysmonconfig-edr.xml "$OUT/edr-config/sysmon/"
cp configs/falco/falco.edr.yaml "$OUT/edr-config/falco/"
# product branding for the endpoint installers (written by: edrctl plan render ... --configs configs)
cp configs/branding.json "$OUT/edr-config/branding.json"
python3 - <<'PY'
import jinja2, pathlib
env = jinja2.Environment(loader=jinja2.FileSystemLoader("configs"))
for t, d, v in (("clamav/freshclam.conf.j2", "build/edr-config/clamav/freshclam.conf", {"relay_address": "RELAY_ADDRESS"}),
                ("clamav/clamd.conf.j2", "build/edr-config/clamav/clamd.conf", {})):
    pathlib.Path(d).write_text(env.get_template(t).render(**v))
PY
if [ -f "${EDR_PKI_DIR:-.pki}/root-ca.pem" ]; then cp "${EDR_PKI_DIR:-.pki}/root-ca.pem" "$OUT/edr-config/root-ca.pem"
else echo "WARNING: no root-ca.pem found in ${EDR_PKI_DIR:-.pki}; endpoints need it to verify enrollment" >&2; fi

set --
for f in staging/feeds/*.json; do [ -e "$f" ] && set -- "$@" --stix "$f"; done
for f in staging/feeds/*.ioc staging/feeds/*.xml; do [ -e "$f" ] && set -- "$@" --openioc "$f"; done
for f in staging/feeds/*.csv; do [ -e "$f" ] && set -- "$@" --csv "$f"; done
for f in staging/feeds/*.yar; do [ -e "$f" ] && set -- "$@" --yara "$f"; done
[ -f staging/feeds/allowlist.txt ] && set -- "$@" --allowlist staging/feeds/allowlist.txt
edrctl ioc import "$@" --out "$OUT/ioc"

python3 -m pip wheel --quiet --wheel-dir "$OUT/edrctl" ./edrctl
echo "prepared $OUT/"
