<!-- Purpose: Installation and setup instructions for NetWatch Core Manager, Ubuntu endpoints, and Windows endpoints. Runs on: Documentation reference for lab deployment. -->
# NetWatch Deployment & Installation Guide

This guide details how to install and configure NetWatch across the Manager and monitored endpoints on an isolated lab network (FR-7.2, FR-7.3).

---

## 1. Prerequisites

- **Manager Node**: Ubuntu Server 22.04 or 24.04 LTS (minimum 4 GB RAM, 2 vCPUs).
- **Linux Endpoint Node**: Ubuntu Desktop/Server 22.04/24.04.
- **Windows Endpoint Node**: Windows 10/11 or Windows Server 2019/2022.
- **Testing Node**: Kali Linux with Hydra and Nmap installed.
- **Network**: All machines connected to the same bridged LAN (no VPN required, FR-1.6).

---

## 2. Core Manager Setup

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/your-org/NetWatch.git /opt/netwatch
   cd /opt/netwatch
   ```

2. **Execute Manager Installation Script**:
   ```bash
   sudo ./scripts/install-manager.sh
   ```
   This script:
   - Invokes the official Wazuh 4.8 installation assistant.
   - Deploys custom decoders to `/var/ossec/etc/decoders/local_decoder.xml`.
   - Deploys custom detection rules to `/var/ossec/etc/rules/local_rules.xml`.
   - Creates CDB lists (`blacklisted-ips`, `watchlist-ips`, `allowlist`).
   - Configures and starts systemd timers for CTI and Watchlist services.

3. **Configure Environment & API Keys (Rule 3, SR-4)**:
   ```bash
   sudo cp .env.example /etc/netwatch/cti.env
   sudo chmod 600 /etc/netwatch/cti.env
   # Edit and add your free AbuseIPDB API key:
   sudo nano /etc/netwatch/cti.env
   ```

4. **Verify Manager Services**:
   ```bash
   sudo systemctl status wazuh-manager
   sudo systemctl status cti.timer
   sudo systemctl status watchlist.timer
   ```

---

## 3. Ubuntu Endpoint Setup

1. **Run Linux Agent Installer**:
   From the Ubuntu endpoint, execute:
   ```bash
   curl -sSL https://raw.githubusercontent.com/your-org/NetWatch/main/scripts/install-agent-linux.sh | sudo bash -s -- <MANAGER_IP_OR_HOSTNAME>
   ```

2. **Verify Registration & Telemetry**:
   ```bash
   sudo /var/ossec/bin/agent_control -l
   sudo systemctl status wazuh-agent
   ```

---

## 4. Windows Endpoint Setup

1. **Run Windows Agent Installer**:
   Open an elevated PowerShell console and run:
   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   .\scripts\install-agent-windows.ps1 -ManagerHost "<MANAGER_IP_OR_HOSTNAME>"
   ```

2. **Verify Windows Agent**:
   ```powershell
   Get-Service -Name wazuh-agent
   ```

---

## 5. Offline Unit Testing

To verify all CTI, Watchlist, and Active Response components without an active Wazuh cluster:
```bash
python3 -m pytest -v tests/unit/
```
All unit tests execute with synthetic RFC 5737 addresses and require no external network access.
