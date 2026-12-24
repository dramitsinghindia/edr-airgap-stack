# Proof of Concept / Acceptance Test Procedure

Maps the specification's PoC list (clause 9.14) and the ATP table used in the tender documents to automated tests in
`lab/` (run on every CI push) and to the manual steps for the purchaser's test network.

| # | Test | Automated in the lab | Manual on the test network |
|---|---|---|---|
| 1 | Offline bundle import and signature check; tampered bundle rejected | `edrctl/tests/test_bundle.py`, `lab/tests/test_06_updates.py` | Import a bundle; flip one byte; import must fail and be audited |
| 2 | Update crosses each WAN link once; reaches every relay | `test_06::test_unchanged_files_not_resent`, `test_full_chain...` | Compare relay `tc -s` bytes with bundle delta size |
| 3 | 10+ endpoints behind a 64 kbps WAN emulator, traffic within declared figures | `test_07_bandwidth.py` (2 endpoints, 32 kbit/s cap; measurement artifact) | Same at 64 kbps with 10 endpoints; record `bandwidth-steady-state.json` figures |
| 4 | WAN cut at a location; protection continues; store-and-forward on recovery | `test_09_failover.py` (SMS loss) | `tc qdisc add dev <wan> root netem loss 100%` on the relay for 1 h; events arrive after removal |
| 5 | Ransomware simulation, isolation, kill, quarantine | `test_04_response.py`, `tests/test_active_response.py` | Run a benign encryptor test tool on a test VM; expect rule 100300/100105 and auto-isolation |
| 6 | OS coverage per Table 4A | Ubuntu agent in the lab; Windows scripts on CI | One VM per OS row; install with the single-file installer from the relay; check enrollment, FIM, isolation |
| 6a | One-file installation, relay address and password only | CI `packages` job (Linux dry run, tamper refusal) and Windows job (setup run silently in what-if mode) | Install one endpoint per platform with only `/RELAY=` and the password; time it; check the endpoint joins the right location group |
| 7 | Device control | - | USB storage on Windows with `-BlockUsbStorageWrite`; expect write denial and rule 100500 |
| 8 | RBAC, audit log, reports, SIEM feed | `test_08_reports.py` (API) | Regional admin sees only its region; scheduled PDF report; syslog at the SIEM |
| 9 | DR failover of the Global console | - | Restore procedure in [operations.md](operations.md#disaster-recovery); time it |
| 10 | Agent resource use (spec 4.4) | lab container stats in CI artifacts | Perfmon / `pidstat` over 24 h on representative endpoints |
