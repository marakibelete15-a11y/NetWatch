<!-- Purpose: Shared contract defining file paths, formats, rule IDs, and response policies across all NetWatch components. Runs on: Documentation reference for all NetWatch components. -->
# NetWatch Shared Contract

This document defines the binding operational contract across all NetWatch components (CTI, Watchlist, Manager rules/decoders, Active Response, and Setup scripts). All components must adhere strictly to these file paths, formats, rule IDs, and response behaviors.

## 1. Files

- **IoC list source**: `/var/ossec/etc/lists/blacklisted-ips`, one line per IP in the form `1.2.3.4:`
- **Watchlist source**: `/var/ossec/etc/lists/watchlist-ips`, same format (`IP:`). Reason and timestamp live in a JSON state file and audit log, not in the CDB file: `/var/lib/netwatch/watchlist.json` and `/var/log/netwatch/watchlist.log`
- **Allowlist**: `/var/ossec/etc/lists/allowlist` (manager side) and `active-response/allowlist.example` (endpoint side). Format: one IPv4/IPv6 address or CIDR per line, `#` comments allowed.
- **Alerts read from**: `/var/ossec/logs/alerts/alerts.json`
- **AR log**: `/var/ossec/logs/active-responses.log` (Linux) and the equivalent on Windows (`C:\Program Files (x86)\ossec-agent\active-response\active-responses.log`).
- **Block-state file**: JSON, one entry per blocked IP with block type, time and triggering rule (`/var/lib/netwatch/blocked-ips.json` on Linux, `C:\ProgramData\NetWatch\blocked-ips.json` on Windows).

## 2. Rule IDs (Reserved Range 100000+)

Reserved range 100000+; do not touch default Wazuh rules (FR-3.10). Kept in `manager/rules/RULE_IDS.md`.

| ID | Meaning | Level | Response |
|---|---|---|---|
| 100100 | IP found in blacklisted-ips (CTI match) | 12 | permanent block |
| 100110 | Failed-login base rule (SSH, Windows 4625) | 3 | none |
| 100111 | Repeated attempts below thresholds | 5 | timed block |
| 100112 | Brute force over threshold | 10 | permanent block, watchlist |
| 100120 | Firewall drop/refused base rule | 3 | none |
| 100121 | Port scan over threshold | 10 | permanent block, watchlist |
| 100130 | Any activity from IP in watchlist-ips | 9 | alert only |

Thresholds and time windows must be configurable (FR-3.9). Use ATT&CK IDs T1110 (brute force) and T1046 (network service discovery).

## 3. Response Policy (SRS Section 3.6)

| Source IP Situation | Detection | Response |
|---|---|---|
| Malicious IP of this year (on IoC list) – any connection | Threat-intelligence rule; high severity (100100) | Completely and permanently close the IP: block all traffic to and from it on the endpoint until an administrator removes it. |
| Malicious IP that also brute-forces or port scans | Both rule types fire; highest severity (100100 + 100112/100121) | Same complete and permanent block. Added to watchlist. |
| Normal IP doing brute force | Behavior rule on failed-login threshold (100112) | Alert and close the IP in the endpoint firewall until an administrator removes it; the watchlist script adds it to the watchlist. |
| Normal IP doing port scan | Behavior rule on connection threshold (100121) | Alert and close the IP in the endpoint firewall until an administrator removes it; the watchlist script adds it to the watchlist. |
| Normal IP making repeated attempts below the brute-force and scan thresholds | Repeated-attempt rule; low-level alert (100111) | Block for a few minutes (configurable), then reopen the IP automatically. |
| Watchlist IP returning later, even with a normal login | Watchlist rule on any activity from the IP (100130) | Alert on every activity that reaches the endpoint; no new block unless it again meets a malicious-IP, brute-force, or port-scan rule. An earlier permanent block remains until an administrator removes it; removing the block does not remove the IP from the watchlist. |
| Allowlisted IP (Manager, administrator and team computers) | May alert | Never blocked and never added to the watchlist. |

Permanent means a full inbound and outbound block until an admin removes it. Timed means a few minutes (configurable), then automatic reopen. Allowlisted IPs are never blocked and never added to the watchlist. The Kali test machine is deliberately **not** on the allowlist.
