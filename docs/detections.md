# Detections: how they are tested and how to add one

The system raises alerts from three rule sets, all loaded by every manager:

| Rules | File | IDs |
|---|---|---|
| Wazuh's own ruleset (Windows, Sysmon, Linux, audit, syslog) | shipped with the manager | below 100000 |
| EDR platform rules: Defender, ClamAV, IOC, ransomware, response, hunting, containers | `configs/wazuh/rules/0900-edr_rules.xml` | 100000-100999 |
| ATT&CK technique rules, added where Wazuh's ruleset gave no alert or the wrong technique | `configs/wazuh/rules/0910-edr_attack_rules.xml` | 101000-101999 |

Current coverage, regenerated after each detection run: [attack-coverage.md](attack-coverage.md), and
[attack-navigator-layer.json](attack-navigator-layer.json) to open in a locally hosted MITRE ATT&CK
Navigator (*Open Existing Layer*).

## How coverage is tested

`detections/cases/` holds one case per attack technique: the event the endpoint logs for it (Sysmon,
Windows Security, System or Defender on Windows; the audit record or syslog line on Linux), written as a
real attack tool or an Atomic Red Team test produces it. `detections/cases/benign.yml` holds everyday
administration that must stay quiet.

`lab/run-detections.sh` starts one manager with the production configuration and rules, feeds every case
into its analysis engine the way an agent's events arrive, and grades the alerts:

* an attack case passes when an alert of **level 7 or more** fires that is mapped to the case's
  technique (or its parent technique);
* a benign case passes when **no** alert of level 7 or more fires.

It takes about five minutes. CI runs it on every change (job *detections*) and fails if any case
fails, so a rule edit cannot silently lose a detection or start alerting on routine work. The full
lab runs the same cases on a regional manager (`lab/tests/test_11_attack_coverage.py`).

What this proves and what it does not: the rules fire on the events these techniques produce. It does
not prove an endpoint records the event (that depends on Sysmon, audit and Defender configured as
shipped), and an attacker can vary a technique beyond these samples. The pilot adds live tests on real
Windows endpoints with Atomic Red Team ([poc-atp.md](poc-atp.md)).

## Which telemetry level each detection needs

A rule can only fire on events the endpoint sends, and the telemetry level of its location decides that
(`telemetry.level`, chosen by the planner or set per location):

| Detections | Events | Sent at |
|---|---|---|
| Windows process, injection, LSASS, Run-key rules (Sysmon 1, 8, 10, 13); services (System 7045); accounts, groups, log clearing, failed logons (Security 4720, 4732, 1102, 4625) | Sysmon, System, Security | all levels |
| Defender detections, ransomware decoys, file changes | Defender log, file integrity monitoring | all levels |
| Network and DNS IOC rules (Sysmon 3, 22); PowerShell script blocks | Sysmon, PowerShell | standard, full |
| **Linux** process, persistence, privilege and tampering rules (101100-101117) | Linux audit log | **standard, full** |
| Linux SSH brute force, account creation (syslog) | syslog, auth log | all levels |

At a location planned at *minimal* telemetry (slow links, see `docs/deployment-plan.md`), Linux endpoints
therefore get only the syslog-based detections. Where Linux servers matter, give that location a higher cap
or set `telemetry: standard` for it (the planner warns if the link cannot carry it).

## Adding a detection

1. **Write the case first**, in `detections/cases/windows.yml` or `linux.yml`:

   ```yaml
   - id: certutil-decode
     technique: T1140
     tactic: defense-evasion
     title: certutil decodes a Base64 payload
     windows:
       sysmon: 1
       data:
         Image: C:\Windows\System32\certutil.exe
         CommandLine: certutil -decode C:\Users\Public\p.b64 C:\Users\Public\p.exe
   ```

   Linux audit cases name the audit key from `configs/auditd/edr.rules`:

   ```yaml
   - id: lin-crontab-root
     technique: T1053.003
     tactic: persistence
     title: Root cron table replaced
     linux:
       audit: {key: edr_persist, exe: /usr/bin/cp, syscall: openat, path: /var/spool/cron/crontabs/root}
   ```

   Add a benign case too if the rule could catch routine work.

2. **Run it** (`lab/run-detections.sh`, or push and run the CI job *detections*). The result for each
   case shows which rules fired; a Linux case that is missed also shows how the event was decoded.

3. **Write the rule** in `0910-edr_attack_rules.xml` with the next free ID, a `<mitre>` technique, and a
   description that says what happened. Run again until the case passes and no benign case fires.

4. `python3 tools/attack_report.py --check` validates the cases and the rules files (CI runs it too).
   Regenerate the coverage page from the run's `attack-results.json`:
   `python3 tools/attack_report.py attack-results.json`.

## Rule-writing notes (learned the hard way)

**Hang Windows rules below Wazuh's rule families**, not below one rule: use
`<if_group>sysmon_event1|sysmon_eid1_detections</if_group>` for Sysmon process events, or
`<if_group>sysmon</if_group>` with `<field name="win.system.eventID">^13$</field>` for other Sysmon
events. Wazuh evaluates children in order and stops at the first match, so a sibling of a built-in rule
(for example the level-4 rule 92052) is never reached; a child of every rule in the family always is.

**Same for Linux audit rules**: use `<if_group>audit|audit_detections</if_group>`. Built-in rule 92600
("Executed python script", level 0) otherwise hides any rule on an event from Python.

**Windows field values have doubled backslashes and escaped quotes.** The decoder stores
`C:\Users\Public\x.exe` as `C:\\Users\\Public\\x.exe` and `"` as `\"`. Write a path separator as `\\+`
and an optional quote as `\\?"?`. A pattern for one folder name (`\\temp\\`) happens to match either
way; one spanning two (`\\users\\public\\`) only matches with `\\+`. A UNC path then starts with four
backslashes, so anchor it: `(^|[\s"'])\\{2,}server`.

**Linux audit arguments: plain or hex.** The decoder keeps only the first plain arguments, and auditd
hex-encodes any argument containing a space or a quote (`sh -c "curl ... | sh"`). Match the raw record:
a plain argument as `a1="-e"`, and text inside a hex argument as its upper-case hex (`/dev/tcp/` is
`2F6465762F7463702F`; any text appears at an even offset of the hex).

**`$` starts an XML variable** in a rules file, even inside a regex: `$true` stops the manager from
starting. Write a literal dollar as `\x24`. `tools/attack_report.py --check` catches this.

**Exclude the legitimate writer, not the file.** For file-watch keys (`edr_persist`, `edr_identity`,
`edr_priv`, `edr_tamper`) the rules exclude the programs that legitimately change those files (package
managers, account tools, `visudo`, the agent itself) with a negated `audit.exe` field, so a change by
anything else still alerts.

## Automatic actions

A rule in group `edr_auto_isolate` isolates the endpoint; `edr_auto_quarantine` quarantines the file.
Reserve them for detections that are nearly always malicious: confirmed ransomware (Defender, decoys,
the file-change burst, shadow-copy deletion), LSASS memory reads and known-bad hashes. The ATT&CK rules
above raise alerts only.
