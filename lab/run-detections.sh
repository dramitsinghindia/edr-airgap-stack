#!/bin/sh
# ATT&CK detection cases against one Wazuh manager with the production ruleset (a few minutes):
#   lab/run-detections.sh            start the manager, replay detections/cases, tear down
#   KEEP=1 lab/run-detections.sh     leave it running (re-run the cases with LAB_DETECT_SERVICE=master
#                                    python3 -m pytest lab/tests/test_11_attack_coverage.py)
# Results: .state/attack-results.json; make the report with tools/attack_report.py.
set -eu
cd "$(dirname "$0")"
LAB=$(pwd)
STATE="$LAB/.state"
ART=${ARTIFACTS_DIR:-$LAB/.artifacts}
mkdir -p "$STATE" "$ART"
export COMPOSE_PROJECT_NAME=edrlab
DC="docker compose -f $LAB/docker-compose.yml"

python3 "$LAB/render.py"
finish() {
  rc=$?
  trap - EXIT
  cp "$STATE/attack-results.json" "$ART/" 2>/dev/null || true
  $DC exec -T master cat /var/ossec/logs/ossec.log > "$ART/master-ossec.log" 2>/dev/null || true
  $DC exec -T master cat /var/ossec/logs/alerts/alerts.json > "$ART/master-alerts.json" 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo "--- manager errors"; grep -E "ERROR|CRITICAL" "$ART/master-ossec.log" | tail -40 || true
    $DC logs --no-color --tail 40 master 2>&1 || true
  fi
  [ "${KEEP:-0}" = "1" ] || $DC down -v --remove-orphans
  exit "$rc"
}
trap finish EXIT
$DC up -d --no-deps master
i=0
until curl -fsk -u 'wazuh-wui:MyS3cr37P450r.*-' -X POST https://127.0.0.1:55000/security/user/authenticate >/dev/null 2>&1; do
  i=$((i + 5)); [ $i -ge 300 ] && { echo "timeout waiting for the Wazuh API"; exit 1; }; sleep 5
done
until $DC exec -T master test -S /var/ossec/queue/sockets/queue; do sleep 2; done
sleep 10
LAB_DETECT_SERVICE=master python3 -m pytest "$LAB/tests/test_11_attack_coverage.py" -v -s \
  --junitxml="$ART/detections-junit.xml" -o cache_dir="$STATE/.pytest"
