#!/bin/sh
# Build the single-file agent packages from a test payload and check the POSIX ones (run as root).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
cd "$ROOT"
sh staging/prepare.sh >/dev/null
[ -f build/edr-config/root-ca.pem ] || echo "-----BEGIN CERTIFICATE-----" > build/edr-config/root-ca.pem
python3 tests/make_test_payload.py "$WORK/payload"
python3 tools/build_agent_packages.py --payload "$WORK/payload" --out "${OUT:-$WORK/agent}"
OUT=${OUT:-$WORK/agent}
SHORT=$(sed -n 's/^ *"short_name": *"\([^"]*\)".*/\1/p' configs/branding.json)
RUN="$OUT/$SHORT-edr-agent-linux-x86_64.run"
echo pw > "$WORK/pw"

echo "== extract and verify"
mkdir "$WORK/x"; sh "$RUN" --extract "$WORK/x" >/dev/null
test -f "$WORK/x/install-edr-agent.sh" && test -f "$WORK/x/payload/edr-config/branding.json"

echo "== dry-run install takes components from the package, location files from the relay"
sh "$RUN" --relay 10.30.0.10 --password-file "$WORK/pw" --group ci --dry-run > "$WORK/dry.log" 2>&1
cat "$WORK/dry.log"
grep -q "cp .*/payload/wazuh-packages/wazuh-agent_" "$WORK/dry.log"
grep -q "region/velociraptor/client.config.yaml" "$WORK/dry.log"
grep -q "/usr/local/bin/$SHORT-responder" "$WORK/dry.log"
if grep -q "curl .*wazuh-packages" "$WORK/dry.log"; then echo "package fetched over the network" >&2; exit 1; fi

echo "== a damaged package is refused before anything runs"
python3 - "$RUN" "$WORK/bad.run" <<'PY'
import gzip, io, sys, tarfile
data = open(sys.argv[1], "rb").read()
cut = data.index(b"exit $?\n") + len(b"exit $?\n")
src = tarfile.open(fileobj=io.BytesIO(gzip.decompress(data[cut:])))
buf = io.BytesIO(); dst = tarfile.open(fileobj=buf, mode="w")
for m in src.getmembers():
    f = src.extractfile(m) if m.isfile() else None
    if f and m.name.endswith(".deb"):
        b = bytearray(f.read()); b[0] ^= 1; dst.addfile(m, io.BytesIO(bytes(b)))
    else:
        dst.addfile(m, f)
dst.close()
open(sys.argv[2], "wb").write(data[:cut] + gzip.compress(buf.getvalue()))
PY
if sh "$WORK/bad.run" --relay 10.30.0.10 --password-file "$WORK/pw" --dry-run 2>"$WORK/bad.err"; then
  echo "damaged package was accepted" >&2; exit 1
fi
grep -q "package damaged" "$WORK/bad.err"
echo "agent packages OK"
