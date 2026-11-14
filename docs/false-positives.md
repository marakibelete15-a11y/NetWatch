<!-- Purpose: Operational guidance on identifying, preventing, and mitigating false positives in NetWatch. Runs on: Documentation reference for SOC analysts and lab operators. -->
# NetWatch False Positive Guide & Operational Notes

In an automated SOC-as-a-Service environment where Active Response executes host-level firewall blocks, false positives can cause unintended service disruption. This document provides actionable guidance for SOC analysts and lab administrators.

## 1. Common Sources of False Positives

| Scenario | Affected Rule | Risk | Root Cause |
|---|---|---|---|
| **Administrative / Staff typos** | 100111 (Timed), 100112 (Permanent) | Admin gets locked out of an endpoint | IT admin entering wrong password multiple times |
| **Internal Vulnerability Scanning** | 100121 (Port Scan) | Security scanner blocked | Authorized scanner (e.g. OpenVAS/Nessus) running scans |
| **Shared / CGNAT IP Addresses** | 100100 (CTI), 100130 (Watchlist) | Legitimate users blocked | A benign user sharing a public IP previously flagged for abuse |
| **Stale Threat Intelligence** | 100100 (CTI match) | Legitimate cloud/CDN traffic dropped | CTI feed contains reallocated cloud IPs (AWS/Azure) from old campaigns |

## 2. Prevention Mechanisms

### Robust System Allowlist
- All trusted management infrastructure (Manager VM, IT admin workstations, default gateways, authorized scanners) **must** be listed in `/var/ossec/etc/lists/allowlist` on the Manager and `/var/ossec/etc/lists/allowlist` on endpoints.
- Allowlist supports both individual IPs and CIDR subnets (e.g. `192.168.1.0/24`).
- Any address matching the allowlist is **strictly exempt** from firewall blocking (SR-5) and from watchlist enrollment (SR-10).

### Current-Year CTI Filtering (FR-2.2)
- Stale threat intelligence accounts for over 80% of CTI false positives.
- NetWatch drops feed records older than the current calendar year on each refresh cycle, preventing historical IPs that have since rotated back to legitimate owners from triggering blocks.

### Configurable Thresholds & Windows (FR-3.9)
- If normal student lab activity triggers rule 100111 or 100112 prematurely:
  - Increase `<frequency>` in `manager/rules/local_rules.xml` (e.g., from 8 to 12).
  - Reduce `<timeframe>` (e.g., from 120s to 60s).

## 3. Incident Triage and Remediation

When a legitimate user or system is mistakenly blocked:

1. **Immediate Unblock on the Endpoint**:
   - On Linux endpoint:
     ```bash
     sudo /var/ossec/active-response/bin/netwatch-block.sh unblock <IP>
     ```
   - On Windows endpoint:
     ```powershell
     powershell -ExecutionPolicy Bypass -File "C:\Program Files (x86)\ossec-agent\active-response\bin\netwatch-block.ps1" -Action unblock -IPAddress <IP>
     ```

2. **Remove from Watchlist on the Manager (FR-4.10)**:
   ```bash
   python3 -m watchlist.main remove <IP> --compile
   ```

3. **Whitelist the Host**:
   Add the IP to `/var/ossec/etc/lists/allowlist` to prevent recurrent blocks.
