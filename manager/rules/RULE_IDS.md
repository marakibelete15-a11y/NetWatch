<!-- Purpose: Reference documentation of NetWatch custom Wazuh rule IDs, severity levels, and response policies. Runs on: Documentation reference for Wazuh manager. -->
# NetWatch Rule ID Map

All NetWatch custom detection rules are assigned unique identifiers within the reserved `100000+` range (FR-3.10) to avoid any collision with standard Wazuh upstream rulesets.

## Detection & Response Matrix

| Rule ID | Meaning / Detection Description | Level | MITRE ATT&CK | Trigger Condition | Active Response Action |
|---|---|---|---|---|---|
| **100100** | IP found in `blacklisted-ips` (CTI match) | 12 | T1071 (Application Layer Protocol) | Any inbound packet or connection where `srcip` matches Wazuh CDB list `etc/lists/blacklisted-ips` | Permanent block (inbound & outbound) |
| **100110** | Failed-login base rule | 3 | T1110 (Brute Force) | Single failed authentication event (SSH `sshd: Failed password` or Windows Security Event 4625) | None (collector rule) |
| **100111** | Repeated attempts below thresholds | 5 | T1110 (Brute Force) | 3 failed logins within 120 seconds from the same source IP (`<frequency>3</frequency>`, `<timeframe>120</timeframe>`) | Timed block (configurable, default 180 seconds) |
| **100112** | Brute force over threshold | 10 | T1110 (Brute Force) | 8 failed logins within 120 seconds from the same source IP (`<frequency>8</frequency>`, `<timeframe>120</timeframe>`) | Permanent block + enrolled in `watchlist-ips` |
| **100120** | Firewall drop / refused base rule | 3 | T1046 (Network Service Discovery) | Single dropped or rejected connection attempt recorded in iptables, nftables, or Windows Defender Firewall logs | None (collector rule) |
| **100121** | Port scan over threshold | 10 | T1046 (Network Service Discovery) | 10 firewall drops/refusals within 60 seconds from the same source IP (`<frequency>10</frequency>`, `<timeframe>60</timeframe>`) | Permanent block + enrolled in `watchlist-ips` |
| **100122** | Windows Defender Firewall drop/refused base rule | 3 | T1046 (Network Service Discovery) | Single dropped/rejected Windows Defender Firewall connection | None (collector rule) |
| **100130** | Any activity from IP in `watchlist-ips` | 9 | T1078 (Valid Accounts) | Any log (authentication, web request, or network packet) where `srcip` matches Wazuh CDB list `etc/lists/watchlist-ips` | Alert only (no duplicate block command) |

## Configuration Notes (FR-3.9)
- Timeframes and frequencies can be customized directly in `manager/rules/local_rules.xml` or via XML entity declarations without changing detection logic.
- Allowlisted IPs (declared in `/var/ossec/etc/lists/allowlist`) are never blocked and never added to the watchlist.
