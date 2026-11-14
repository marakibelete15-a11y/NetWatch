<!-- Purpose: Step-by-step presentation script for live university lab demonstrations. Runs on: Documentation reference for presenters and evaluators. -->
# NetWatch Live Demonstration & Evaluation Guide

This guide provides a structured 10-minute presentation script for demonstrating NetWatch to university professors, evaluators, and students (FR-7.3, 7.2).

---

## 1. Introduction & Architecture (2 Minutes)

1. **Open Wazuh Dashboard** (`https://<MANAGER_IP>`):
   - Highlight the **multi-tenant log collection** view showing both Ubuntu and Windows endpoints active.
   - Explain the hub-and-spoke architecture and encryption over port 1514 (SR-1).
2. **Explain the Dual Detection Paradigm**:
   - **Threat Intelligence**: CTI script automatically tracking current-year IoCs in `/var/ossec/etc/lists/blacklisted-ips`.
   - **Behavioral Detection**: Tracking unlisted attackers who attempt brute force or port scans, adding them to `/var/ossec/etc/lists/watchlist-ips`.

---

## 2. Live Attack & Automated Response (5 Minutes)

### Step 1: SSH Brute Force Demonstration
1. Open two terminal windows side-by-side:
   - Left Terminal: SSH session on Ubuntu endpoint (`sudo iptables -L NETWATCH-BLOCK -v -n`).
   - Right Terminal: Kali attack machine.
2. From Kali, execute the SSH brute force:
   ```bash
   hydra -l testuser -P /tmp/passwords.txt -t 1 ssh://192.168.1.50
   ```
3. **Observe**:
   - After 8 failed attempts, Hydra hangs as the connection is dropped.
   - On Ubuntu endpoint: `NETWATCH-BLOCK` chain now shows inbound and outbound DROP rules for Kali's IP.
   - In Wazuh Dashboard: **Rule 100112** (Level 10) fires with MITRE ATT&CK **T1110**.

### Step 2: Offender Watchlist Verification
1. On the Manager VM, inspect the persistent watchlist:
   ```bash
   python3 -m watchlist.main list
   ```
2. Point out that Kali's IP is now listed with reason `brute_force`, hit count, and timestamps.
3. Show `/var/ossec/etc/lists/watchlist-ips` compiled CDB list.

### Step 3: Watchlist Return Alert (Rule 100130)
1. Simulate the admin lifting the firewall block:
   ```bash
   sudo /var/ossec/active-response/bin/netwatch-block.sh unblock 192.168.1.100
   ```
2. From Kali, log in with legitimate credentials:
   ```bash
   ssh student@192.168.1.50
   ```
3. **Observe**:
   - Login succeeds, but Wazuh instantly triggers **Rule 100130** (Level 9), alerting analysts that a previously flagged offender has reconnected!

---

## 3. Threat Hunting & Visualizations (3 Minutes)

1. **Navigate to Wazuh MITRE ATT&CK Heatmap**:
   - Show how the brute force (T1110) and port scan (T1046) detections highlight in real time on the matrix.
2. **Demonstrate Proactive Hunting**:
   - Query historical events in Discover for the offender IP:
     `data.srcip: "192.168.1.100"`
   - Show all pre-attack reconnaissance probes and post-attack activity correlated across indices.
