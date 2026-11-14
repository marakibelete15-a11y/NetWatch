<!-- Purpose: Instructions for verifying NetWatch decoders and rules using wazuh-logtest. Runs on: Linux Wazuh manager host. -->
# Testing NetWatch Decoders and Rules with wazuh-logtest

This guide details how M1 verifies the custom decoders in `manager/decoders/local_decoder.xml` and rules in `manager/rules/local_rules.xml` using the interactive `/var/ossec/bin/wazuh-logtest` tool.

## Setup Requirements

1. Ensure `local_decoder.xml` is placed or symlinked into `/var/ossec/etc/decoders/local_decoder.xml`.
2. Ensure `local_rules.xml` is placed or symlinked into `/var/ossec/etc/rules/local_rules.xml`.
3. Ensure test CDB lists are populated and compiled:
   ```bash
   echo "198.51.100.14:" | sudo tee /var/ossec/etc/lists/blacklisted-ips
   echo "198.51.100.90:" | sudo tee /var/ossec/etc/lists/watchlist-ips
   sudo /var/ossec/bin/wazuh-makelists
   ```

## Running wazuh-logtest

Start the interactive testing session:
```bash
sudo /var/ossec/bin/wazuh-logtest
```

### 1. Test Rule 100100 (CTI Match)
Paste:
```
kernel: [NETWATCH-DROP] IN=eth0 OUT= MAC=52:54:00:12:34:56:52:54:00:ab:cd:ef:08:00 SRC=198.51.100.14 DST=192.168.1.50 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=12345 DF PROTO=TCP SPT=45678 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
```
**Expected Output**:
- **Phase 1**: Decoded as `netwatch-firewall`.
- **Phase 2**: `srcip: '198.51.100.14'`, `dstip: '192.168.1.50'`, `dstport: '22'`.
- **Phase 3**: Rule `100100` fired (Level 12). Description includes `CTI IoC match`.

### 2. Test Rule 100110 (Single SSH Authentication Failure)
Paste:
```
Nov 14 08:00:01 ubuntu-endpoint sshd[1234]: Failed password for invalid user admin from 198.51.100.99 port 49152 ssh2
```
**Expected Output**:
- **Phase 1**: Decoded as `sshd`.
- **Phase 2**: `srcip: '198.51.100.99'`, `srcuser: 'admin'`.
- **Phase 3**: Rule `100110` fired (Level 3).

### 3. Test Rule 100111 & 100112 (Frequency Rules)
Paste the following line multiple times:
```
Nov 14 08:01:00 ubuntu-endpoint sshd[2345]: Failed password for root from 198.51.100.77 port 48110 ssh2
```
- On the 3rd attempt: Rule `100111` fires (Level 5, Timed block).
- On the 8th attempt: Rule `100112` fires (Level 10, Permanent block & Watchlist).

### 4. Test Rule 100120 & 100121 (Port Scan)
Paste the following line multiple times:
```
kernel: [NETWATCH-DROP] IN=eth0 OUT= SRC=203.0.113.88 DST=192.168.1.50 LEN=40 PROTO=TCP SPT=55123 DPT=80
```
- On the 1st attempt: Rule `100120` fires (Level 3, base firewall drop).
- On the 10th attempt: Rule `100121` fires (Level 10, Port scan detected).

### 5. Test Rule 100130 (Watchlist Return Activity)
Paste:
```
Nov 14 08:30:00 ubuntu-endpoint sshd[5678]: Accepted password for student from 198.51.100.90 port 51234 ssh2
```
**Expected Output**:
- Phase 3: Rule `100130` fired (Level 9). Description includes `watchlisted offender IP`.
