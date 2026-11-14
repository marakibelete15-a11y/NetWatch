<!-- Purpose: Testing procedures for offline unit tests, logtest decoding, and end-to-end lab attack simulations. Runs on: Developer workstation or Linux Wazuh manager. -->
# NetWatch Testing & Validation Guide

This document describes the three levels of testing available in NetWatch:
1. **Automated Offline Unit Tests** (`pytest`)
2. **Rule & Decoder Verification** (`wazuh-logtest`)
3. **End-to-End Live Attack Simulation** (Hydra / Nmap)

---

## 1. Automated Offline Unit Tests

NetWatch includes a comprehensive offline test suite in `tests/unit/` using synthetic RFC 5737 documentation IP addresses.

### Running the Test Suite
```bash
# Run all unit tests
python3 -m pytest -v tests/unit/
```

### Test Coverage Highlights
- `test_cti_core.py`: IP syntax validation, allowlist checking, Feodo Tracker / AbuseIPDB parsing, and atomic CDB writing.
- `test_cti_hardening.py`: Current-year freshness filter (FR-2.2), feed-failure resilience (FR-2.7), and audit diff metrics (FR-2.8).
- `test_watchlist.py`: Incremental `alerts.json` tailing, deduplication, log poisoning rejection (SR-10), and admin CLI commands.
- `test_active_response.py`: Command injection rejection (SR-9) and Active Response parameter parsing.

---

## 2. Rule & Decoder Verification (`wazuh-logtest`)

Use the interactive `wazuh-logtest` utility on the Manager host to test decoders and rules without live attack traffic:
```bash
sudo /var/ossec/bin/wazuh-logtest
```
See `tests/logtest/sample_events.txt` and `tests/logtest/README.md` for exact test lines and expected phases.

---

## 3. Live Attack Simulation (Lab Test VM)

Once the Manager and endpoints are active, execute the documented Hydra and Nmap commands from `docs/attack-simulation.md`:
- Scenario 1: Malicious IP connection test (Rule 100100)
- Scenario 2: Behavioral port scan test (Rule 100121)
- Scenario 4: SSH password brute force (Rule 100112)
- Scenario 5: Windows RDP brute force (Rule 100112)
- Scenario 6: Repeated attempts below threshold (Rule 100111 timed block)
- Scenario 7: Watchlist return alert test (Rule 100130)
