#!/bin/sh
# End-to-end test run of the EDR stack lab. Used by CI (.github/workflows/ci.yml) and by hand:
#   lab/run-e2e.sh            build, start, test, collect logs, tear down
#   KEEP=1 lab/run-e2e.sh     leave the lab running afterwards
#   LAB_TESTS="test_10_wan.py" lab/run-e2e.sh   run only these test files (the WAN suite is not in
#                                               the default run: it takes about 45 minutes)
# Needs: docker compose v2, python3 with edrctl + jinja2 + pytest, gpg, ssh-keygen, openssl.
set -eu
cd "$(dirname "$0")"
LAB=$(pwd)
STATE="$LAB/.state"
ART=${ARTIFACTS_DIR:-$LAB/.artifacts}
mkdir -p "$STATE" "$ART"
export COMPOSE_PROJECT_NAME=edrlab
DC="docker compose -f $LAB/docker-compose.yml"

log() { printf '\n==> %s\n' "$*"; }

# 1. staging signing key (stands in for the purchaser's offline signing key)
if [ ! -f "$STATE/trust/edr-signing.gpg" ]; then
  log "creating lab signing key"
  mkdir -p "$STATE/gnupg" "$STATE/trust"; chmod 700 "$STATE/gnupg"
  gpg --homedir "$STATE/gnupg" --batch --pinentry-mode loopback --passphrase '' \
      --quick-gen-key "EDR Lab Signing <signing@edr.lab>" ed25519 sign 30d
  gpg --homedir "$STATE/gnupg" --export > "$STATE/trust/edr-signing.gpg"
fi

log "rendering configuration from production templates"
python3 "$LAB/render.py"
# the relay cap comes from the deployment plan (lab/deployment.yml), as on a production relay
EDR_CAP_KBPS=$(cat "$STATE/edr_cap_kbps"); export EDR_CAP_KBPS

log "building images"
$DC --profile agents build

collect() {
log "collecting logs to $ART"
$DC --profile agents ps -a > "$ART/compose-ps.txt" 2>&1 || true
$DC --profile agents logs --no-color > "$ART/compose.log" 2>&1 || true
for s in master sms1 sms2; do
  $DC exec -T "$s" cat /var/ossec/logs/ossec.log > "$ART/$s-ossec.log" 2>/dev/null || true
  $DC exec -T "$s" cat /var/ossec/logs/alerts/alerts.json > "$ART/$s-alerts.json" 2>/dev/null || true
done
for a in agent1 agent2; do
  $DC exec -T "$a" cat /var/ossec/logs/ossec.log > "$ART/$a-ossec.log" 2>/dev/null || true
  $DC exec -T "$a" cat /var/ossec/logs/active-responses.log > "$ART/$a-ar.log" 2>/dev/null || true
  $DC exec -T "$a" cat /var/log/velociraptor-client.log > "$ART/$a-velociraptor.log" 2>/dev/null || true
done
$DC exec -T velo1 sh -c 'cat /data/frontend.log /data/forwarder.log' > "$ART/velo1.log" 2>/dev/null || true
cp "$STATE"/bandwidth-*.json "$STATE"/wan-*.json "$STATE"/decoy-*.json "$STATE"/attack-results.json "$ART/" 2>/dev/null || true
}

finish() {
  rc=$?
  trap - EXIT
  collect
  if [ "$rc" -ne 0 ]; then
    log "failed (rc=$rc): last indexer, master and sms1 log lines"
    for s in indexer master sms1; do echo "--- $s"; $DC logs --no-color --tail 60 "$s" 2>&1 || true; done
    for a in agent1 agent2; do echo "--- $a ossec.log"; tail -n 80 "$ART/$a-ossec.log" 2>/dev/null || true; done
    echo "--- sms1 ossec.log errors"; grep -E "ERROR|WARNING" "$ART/sms1-ossec.log" 2>/dev/null | grep -v indexer-connector | tail -40 || true
  fi
  if [ "${KEEP:-0}" != "1" ]; then
    log "tearing down"
    $DC --profile agents down -v --remove-orphans
  fi
  exit "$rc"
}

trap finish EXIT
log "starting infrastructure"
$DC up -d

wait_for() { # wait_for <seconds> <description> <command...>
  t=$1; d=$2; shift 2; i=0
  until "$@" >/dev/null 2>&1; do
    i=$((i + 5)); [ $i -ge "$t" ] && { echo "timeout waiting for $d"; return 1; }; sleep 5
  done; echo "ready: $d (${i}s)"
}
wait_for 300 indexer curl -fsk -u admin:SecretPassword https://127.0.0.1:9200/_cluster/health
wait_for 300 "wazuh API" curl -fsk -u 'wazuh-wui:MyS3cr37P450r.*-' -X POST https://127.0.0.1:55000/security/user/authenticate
wait_for 300 "cluster workers" sh -c "$DC exec -T master /var/ossec/bin/cluster_control -l | grep -q sms1 && $DC exec -T master /var/ossec/bin/cluster_control -l | grep -q sms2"

log "creating agent group from rendered policy"
python3 "$LAB/tests/lab.py" create-group loc01-lowbw "$STATE/shared/loc01-lowbw/agent.conf"

log "starting endpoints"
$DC --profile agents up -d agent1 agent2

log "running end-to-end tests"
if [ -n "${LAB_TESTS:-}" ]; then
  set --; for t in $LAB_TESTS; do set -- "$@" "$LAB/tests/$t"; done
else
  set -- "$LAB/tests" --ignore="$LAB/tests/test_10_wan.py"
fi
python3 -m pytest "$@" -v -rP --junitxml="$ART/e2e-junit.xml" -o cache_dir="$STATE/.pytest"
