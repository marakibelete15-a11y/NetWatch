<!-- Purpose: Approved attack simulation guide using Hydra and Nmap for NetWatch validation. Runs on: Kali Linux test machine in isolated university lab only. -->
# NetWatch Attack Simulation Guide

> [!WARNING]
> **SAFETY NOTICE (SR-8)**: All attack simulations documented in this guide are strictly designed for an isolated, university-authorized lab network. Commands must **only** target the dedicated Ubuntu and Windows test virtual machines. The Kali attack machine is deliberately **not** included on the system allowlist.

## Environment Variables / Placeholders

Before running tests from the Kali machine, define your target IP variables:
```bash
export TARGET_UBUNTU_IP="192.168.1.50"    # Replace with your Ubuntu endpoint IP
export TARGET_WINDOWS_IP="192.168.1.60"   # Replace with your Windows endpoint IP
export KALI_IP="192.168.1.100"            # Your Kali testing machine IP
```

---

## Scenario 1: Connection from Known-Bad IP (CTI Match)
- **Goal**: Validate CTI CDB list lookup (FR-3.3, Rule 100100) and permanent bidirectional blocking (FR-4.2).
- **Setup on Manager**:
  Temporarily register the Kali IP on the CTI blacklisted list:
  ```bash
  echo "${KALI_IP}:" | sudo tee -a /var/ossec/etc/lists/blacklisted-ips
  sudo /var/ossec/bin/wazuh-makelists
  ```
- **Execution from Kali**:
  Initiate a single TCP connection to the Ubuntu target:
  ```bash
  nc -zv -w 3 ${TARGET_UBUNTU_IP} 22
  ```
- **Expected Verification**:
  1. Wazuh alerts log registers **Rule 100100** (Level 12, CTI Match).
  2. Endpoint Active Response installs permanent inbound & outbound drop rules:
     ```bash
     sudo iptables -L NETWATCH-BLOCK -v -n
     ```
  3. All subsequent traffic from `${KALI_IP}` is immediately dropped (FR-4.7).

---

## Scenario 2: Port Scan from Normal IP (Behavioral Detection)
- **Goal**: Validate network port-scan threshold detection (FR-3.5, Rule 100121) and automatic watchlist enrollment (FR-2.10, FR-4.3).
- **Execution from Kali**:
  Run a multi-port SYN probe against closed/filtered ports exceeding the 10-packet / 60-second threshold:
  ```bash
  nmap -sS -p 21,22,23,25,80,110,139,443,445,3389,8080 --max-rate 50 ${TARGET_UBUNTU_IP}
  ```
- **Expected Verification**:
  1. Host firewall logs dropped connections with `[NETWATCH-DROP]` prefix.
  2. Wazuh fires **Rule 100120** (base drops), and then **Rule 100121** (Level 10, Port scan detected, MITRE T1046).
  3. Active Response completely closes `${KALI_IP}` in the endpoint firewall.
  4. The Watchlist service adds `${KALI_IP}` to `/var/lib/netwatch/watchlist.json` and compiles `/var/ossec/etc/lists/watchlist-ips`.

---

## Scenario 3: Port Scan from Malicious IP (Combined Detection)
- **Goal**: Validate that an IP present on the CTI list that also performs a port scan triggers both rules at maximum severity.
- **Setup**: Kali IP remains on `blacklisted-ips`.
- **Execution from Kali**:
  ```bash
  nmap -sS -p 1-50 -T4 ${TARGET_UBUNTU_IP}
  ```
- **Expected Verification**:
  - Both **Rule 100100** (Level 12) and **Rule 100121** (Level 10) trigger. Highest severity prevails.
  - IP is permanently blocked and enrolled onto the watchlist.

---

## Scenario 4: SSH Password Guessing from Normal IP (Brute Force)
- **Goal**: Validate authentication brute-force detection (FR-3.4, Rule 100112, MITRE T1110) against Ubuntu endpoint.
- **Prerequisites**: Ensure SSH is reachable and Kali IP is unblocked:
  ```bash
  # Create a small candidate password file
  cat << 'EOF' > /tmp/passwords.txt
  password123
  admin2024
  letmein1
  rootpass
  toor
  12345678
  summer2024
  welcome1
  testpass99
  EOF
  ```
- **Execution from Kali**:
  Launch Hydra targeting SSH (exceeding 8 attempts in 120s):
  ```bash
  hydra -l testuser -P /tmp/passwords.txt -t 1 ssh://${TARGET_UBUNTU_IP}
  ```
- **Expected Verification**:
  1. Base failed logins trigger **Rule 100110** (Level 3).
  2. On 8th failure within 120s, **Rule 100112** fires (Level 10).
  3. Active Response triggers permanent block. Hydra connection hangs/drops.
  4. IP is recorded in `/var/lib/netwatch/watchlist.json` with reason `brute_force`.

---

## Scenario 5: RDP Password Guessing against Windows Endpoint
- **Goal**: Validate Windows Security Event 4625 detection and brute-force response.
- **Execution from Kali**:
  ```bash
  hydra -l Administrator -P /tmp/passwords.txt -t 1 rdp://${TARGET_WINDOWS_IP}
  ```
- **Expected Verification**:
  1. Windows logs Security Event ID 4625.
  2. Wazuh fires **Rule 100112** (Level 10).
  3. Active Response executes `netwatch-block.ps1`, creating inbound/outbound Windows Defender Firewall rules.
  4. IP is added to the watchlist.

---

## Scenario 6: Repeated Attempts Below Threshold (Timed Block)
- **Goal**: Validate low-level repeated attempts (FR-3.6, Rule 100111) and automatic reopening after timed block (FR-4.4).
- **Execution from Kali**:
  Attempt exactly 3 failed logins (below the 8-attempt brute-force threshold):
  ```bash
  head -n 3 /tmp/passwords.txt > /tmp/short_pass.txt
  hydra -l testuser -P /tmp/short_pass.txt -t 1 ssh://${TARGET_UBUNTU_IP}
  ```
- **Expected Verification**:
  1. Wazuh fires **Rule 100111** (Level 5, Repeated attempts).
  2. Active Response installs a **timed block** (180 seconds).
  3. During the 180s window, Kali cannot reach the endpoint.
  4. After 180 seconds, Wazuh automatically removes the block, and traffic resumes without administrator intervention.
  5. The IP is **not** added to the watchlist.

---

## Scenario 7: Normal Login from Watchlist IP
- **Goal**: Validate that once an IP is on the watchlist, any future activity (even a legitimate login) raises an alert (FR-3.7, Rule 100130) without triggering a redundant firewall block.
- **Setup on Endpoint**:
  Administrator manually lifts the earlier firewall block for Kali:
  ```bash
  sudo /var/ossec/active-response/bin/netwatch-block.sh unblock ${KALI_IP}
  ```
  *(Note: Kali remains on `/var/ossec/etc/lists/watchlist-ips`)*.
- **Execution from Kali**:
  Perform a normal, valid SSH login:
  ```bash
  ssh student@${TARGET_UBUNTU_IP}
  ```
- **Expected Verification**:
  1. SSH connection succeeds.
  2. Wazuh fires **Rule 100130** (Level 9, Activity from watchlist IP).
  3. No new firewall block is installed.

---

## Scenario 8: Allowlist Protection Test
- **Goal**: Verify that an allowlisted IP address is never blocked and never added to the watchlist (FR-4.9, SR-5, SR-10).
- **Setup on Manager & Endpoint**:
  Add a secondary test IP or admin host to `/var/ossec/etc/lists/allowlist`.
- **Execution**:
  Trigger failed logins or scans from that allowlisted IP.
- **Expected Verification**:
  - Wazuh alerts fire for analyst awareness.
  - Active Response logs `STATUS=REFUSED_ALLOWLISTED`.
  - No firewall block is added.
  - Watchlist manager rejects the IP.
