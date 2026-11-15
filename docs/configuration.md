<!-- Purpose: Configuration guide for NetWatch CTI feeds, detection rules, allowlists, and Fedora manager system settings. Runs on: Documentation reference for SOC administrators. -->
# NetWatch Configuration Guide

This document describes how to configure threat feeds, tune detection thresholds, manage system allowlists, and operate the Fedora-based Wazuh Manager.

---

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
To add a new open threat feed, append an entry to the `feeds` array with its parser type (`plaintext`, `feodo_json`, or `abuseipdb_json`). The pipeline normalizes entries, deduplicates addresses, filters stale dates, and automatically compiles the binary CDB list via `wazuh-makelists`. No changes to detection rules are necessary.

---

## 2. Detection Rule Customization (FR-3.9)

Custom detection rules are defined in `manager/rules/local_rules.xml`. Detection thresholds and evaluation windows can be tuned to suit traffic patterns:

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
192.168.1.10        # NetWatch Manager (Fedora)
192.168.1.1         # Default Gateway
192.168.1.0/24      # Management Subnet
```
Entries on the allowlist are **never blocked** and **never enrolled** on the watchlist (SR-5, SR-10).

---

## 4. Fedora Manager System Operations

### Package Management via DNF
The NetWatch manager scripts and tools run on Fedora Linux and rely on RPM packages installable via `dnf`:
```bash
sudo dnf install -y $(grep -v '^#' packages-dnf.txt)
```
Required packages include:
- `python3`, `python3-pip`, `python3-pyyaml`, `python3-requests`, `python3-pytest` (CTI and Watchlist pipeline)
- `firewalld` (host firewall on Fedora)
- `libxml2` (provides `xmllint` for XML validation)
- `curl`, `tar` (archive and feed retrieval)

### Firewalld Configuration
Wazuh services listen on specific TCP ports:
- **1514/tcp**: Agent event connection
- **1515/tcp**: Agent registration / enrollment service
- **55000/tcp**: Manager REST API
- **443/tcp**: Wazuh Indexer and Dashboard HTTPS web console

To inspect or reload firewall state on Fedora:
```bash
sudo firewall-cmd --list-all
sudo firewall-cmd --reload
```

### SELinux Policy & Troubleshooting
Fedora enforces SELinux out of the box. If custom systemd services or Wazuh daemons face file access denials:
1. Inspect AVC audit denials:
   ```bash
   sudo ausearch -m avc -ts recent
   ```
2. Generate and apply custom policy modules if needed:
   ```bash
   sudo ausearch -m avc -ts recent | audit2allow -M netwatch_selinux
   sudo semodule -i netwatch_selinux.pp
   ```
3. In isolated lab environments, verify whether SELinux is the cause of an issue by toggling permissive mode:
   ```bash
   sudo setenforce 0
   ```

### Safe Configuration Snippet Merging
NetWatch provides `scripts/merge-ossec-conf.sh` to safely update `/var/ossec/etc/ossec.conf` with CDB list and Active Response settings:
```bash
sudo ./scripts/merge-ossec-conf.sh /var/ossec/etc/ossec.conf manager/ossec.conf.example
```
The script creates an automatic timestamped backup (`ossec.conf.bak.<timestamp>`), merges or replaces the `<ruleset>` and `<active-response>` definitions between `<!-- BEGIN NETWATCH CONFIG -->` and `<!-- END NETWATCH CONFIG -->`, and validates the resulting file with `xmllint` before exiting.

### Systemd Automation Timers
Automation on the Fedora Manager is handled through native systemd timers:
- `cti.timer`: Triggers daily at midnight to fetch CTI feeds and compile `blacklisted-ips.cdb`.
- `watchlist.timer`: Triggers every 5 minutes to read alerts from `/var/ossec/logs/alerts/alerts.json` and update `watchlist-ips.cdb`.

Monitor timer schedules with:
```bash
systemctl list-timers --all | grep -E "cti|watchlist"
journalctl -u cti.service -n 50
journalctl -u watchlist.service -n 50
```
