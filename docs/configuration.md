<!-- Purpose: Configuration guide for NetWatch CTI feeds, detection rules, allowlists, and response policies. Runs on: Documentation reference for SOC administrators. -->
# NetWatch Configuration Guide

This document describes how to configure threat feeds, adjust detection thresholds, manage the system allowlist, and tune active response policies.

## 1. CTI Feed Configuration (`cti/config.yaml`)

The CTI pipeline is driven by YAML configuration:
```yaml
output_path: /var/ossec/etc/lists/blacklisted-ips
allowlist_path: /var/ossec/etc/lists/allowlist

settings:
  allow_private_ips: false   # Set to true only in the isolated lab for LAN tests
  current_year_only: true    # Enforce current-calendar-year filter (FR-2.2)
  request_timeout: 30
  wazuh_makelists_path: /var/ossec/bin/wazuh-makelists

feeds:
  - name: feodo_tracker
    enabled: true
    parser: feodo_json
    url: https://feodotracker.abuse.ch/downloads/ipblocklist.json

  - name: abuseipdb
    enabled: true
    parser: abuseipdb_json
    url: https://api.abuseipdb.com/api/v2/blacklist
    auth_env: ABUSEIPDB_API_KEY
    params:
      confidenceMinimum: 90
```

### Adding a New Feed (FR-7.4)
To add a new open threat feed, append an entry to the `feeds` array with its parser type (`plaintext`, `feodo_json`, or `abuseipdb_json`). No modifications to Wazuh detection rules are required.

---

## 2. Detection Rule Customization (FR-3.9)

Detection thresholds in `manager/rules/local_rules.xml` can be adjusted to suit network traffic patterns:

- **Brute Force Threshold (Rule 100112)**:
  ```xml
  <rule id="100112" level="10" frequency="8" timeframe="120">
  ```
  Triggers a permanent block when 8 failed logins occur within 120 seconds.
- **Repeated Attempts Threshold (Rule 100111)**:
  ```xml
  <rule id="100111" level="5" frequency="3" timeframe="120">
  ```
  Triggers a timed block (180s) when 3 failed logins occur within 120 seconds.
- **Port Scan Threshold (Rule 100121)**:
  ```xml
  <rule id="100121" level="10" frequency="10" timeframe="60">
  ```
  Triggers a permanent block when 10 dropped packets from the same IP occur within 60 seconds.

---

## 3. Allowlist Management

Edit `/var/ossec/etc/lists/allowlist` on the Manager and endpoints:
```text
# Infrastructure allowlist
127.0.0.1
::1
192.168.1.10        # NetWatch Manager
192.168.1.1         # Default Gateway
192.168.1.0/24      # Management Subnet
```
Entries on the allowlist are **never blocked** and **never enrolled** on the watchlist (SR-5, SR-10).
