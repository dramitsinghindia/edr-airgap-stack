"""ATT&CK coverage: every case in detections/cases must raise a mapped alert (spec 3.x, 7.x).

Results go to .state/attack-results.json; tools/attack_report.py turns them into
docs/attack-coverage.md and an ATT&CK Navigator layer. Runs in the full lab (on sms1) and on its
own against one manager (lab/run-detections.sh, CI job "detections"), in a few minutes.
"""
import json
import os
import time

from attack import grade, load_cases, messages
from lab import STATE, run, sh

SERVICE = os.environ.get("LAB_DETECT_SERVICE", "sms1")
_INJECT = ("import socket,sys\n"
           "s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM);s.connect('/var/ossec/queue/sockets/queue')\n"
           "for m in sys.stdin.buffer.read().split(b'\\x00'):\n"
           "    m and s.send(m)\n")


def _logtest(msg):
    """Decoder and rule trace for a Linux line, to explain a miss."""
    from lab import Api
    location, log = msg[2:].split(":", 1)
    fmt = "audit" if "audit.log" in location else "syslog"
    try:
        out = Api().call("PUT", "/logtest", body={"event": log, "log_format": fmt, "location": location})["data"]["output"]
        return {"decoder": out.get("decoder"), "fields": {k: v for k, v in out.get("data", {}).items()} if out.get("data") else None,
                "rule": out.get("rule")}
    except AssertionError as exc:
        return {"error": str(exc)[:300]}


def test_attack_cases_detected():
    cases = load_cases()
    plan = [(c, *messages(c, n)) for n, c in enumerate(cases, 1)]
    start = int(sh(SERVICE, "wc -l < /var/ossec/logs/alerts/alerts.json").stdout.strip() or 0)
    payload = "\x00".join(m for _, _, msgs in plan for m in msgs)
    run(SERVICE, ["/var/ossec/framework/python/bin/python3", "-c", _INJECT], stdin=payload)
    time.sleep(45)
    lines = sh(SERVICE, f"tail -n +{start + 1} /var/ossec/logs/alerts/alerts.json").stdout.splitlines()
    alerts = []
    for line in lines:
        try:
            alerts.append((line, json.loads(line)))
        except json.JSONDecodeError:
            pass
    results = []
    for case, marker, msgs in plan:
        found = [a for line, a in alerts if marker in line]
        r = grade(case, found)
        if r["status"] not in ("detected", "quiet") and "linux" in case:
            r["trace"] = _logtest(msgs[0])
        if r["status"] not in ("detected", "quiet") and found:
            r["sample"] = found[0].get("data")
        results.append(r)
    (STATE / "attack-results.json").write_text(json.dumps(results, indent=2))
    # also in the job log, between markers, for when artifacts cannot be fetched
    print("ATTACK-RESULTS-BEGIN\n" + json.dumps(results) + "\nATTACK-RESULTS-END")
    summary = {s: sum(r["status"] == s for r in results) for s in ("detected", "alerted", "missed", "quiet", "false-positive")}
    print(json.dumps(summary))
    for r in results:
        if r["status"] not in ("detected", "quiet"):
            print(f"{r['status']:9} {r['id']:40} {r['technique']:10} {json.dumps(r['rule'])[:200]}")
    bad = [r["id"] for r in results if r["status"] not in ("detected", "quiet")]
    assert not bad, f"{len(bad)} of {len(results)} cases not as expected (missed or false positive): {bad}"
