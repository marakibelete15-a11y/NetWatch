<!-- Purpose: Installation and setup instructions for NetWatch Core Manager on Fedora, Ubuntu endpoints, and Windows endpoints. Runs on: Documentation reference for lab deployment. -->
# NetWatch Deployment & Installation Guide

This guide details the complete deployment process for **NetWatch**, a university SOC-as-a-Service lab built on Wazuh SIEM/XDR. In this architecture, the **Wazuh Manager runs directly on Fedora Linux**, while monitored endpoints run on **Ubuntu Linux** and **Windows**.

---

## 1. Environment & Prerequisites

- **Wazuh Manager Node**: Fedora Linux (minimum 4 GB RAM, 2 vCPUs).
- **Linux Endpoint Node**: Ubuntu Desktop/Server 22.04 or 24.04.
- **Windows Endpoint Node**: Windows 10/11 or Windows Server 2019/2022.
- **Testing Node**: Kali Linux with Hydra and Nmap installed (SR-8: only targets authorized lab VMs).
- **Network**: All machines connected to the same bridged LAN (no external VPN required, FR-1.6).

---

## 2. Fedora Wazuh Manager Setup

You can deploy the manager automatically using `sudo ./scripts/install-manager.sh`, or follow the manual step-by-step procedure below.

### Step 1: Configure Static IP or DHCP Reservation
Ensure the Fedora manager has a predictable, static IP on the lab network using NetworkManager (`nmcli`):
```bash
# Identify your network interface
nmcli connection show

# Configure static IP (example: 192.168.1.10/24 with gateway 192.168.1.1)
sudo nmcli connection modify "<CONNECTION_NAME>" \
  ipv4.addresses "192.168.1.10/24" \
  ipv4.gateway "192.168.1.1" \
  ipv4.dns "1.1.1.1 8.8.8.8" \
  ipv4.method manual

# Apply configuration
sudo nmcli connection up "<CONNECTION_NAME>"
ip addr show
```

### Step 2: Install Fedora DNF Packages
Install the required system tools, Python dependencies, and XML utilities using `dnf`:
```bash
sudo dnf install -y curl tar python3 python3-pip python3-pyyaml python3-requests firewalld libxml2
# Alternatively, install using the package list:
sudo dnf install -y $(grep -v '^#' packages-dnf.txt)
```

### Step 3: Configure Firewalld Ports
Open all required ports for Wazuh agent traffic, API queries, and the HTTPS web dashboard:
```bash
sudo systemctl enable --now firewalld

# Port 1514/tcp: Wazuh agent event collection (data traffic)
sudo firewall-cmd --permanent --add-port=1514/tcp

# Port 1515/tcp: Wazuh agent registration / auto-enrollment
sudo firewall-cmd --permanent --add-port=1515/tcp

# Port 55000/tcp: Wazuh Manager RESTful API
sudo firewall-cmd --permanent --add-port=55000/tcp

# Port 443/tcp: Wazuh Dashboard web UI (HTTPS)
sudo firewall-cmd --permanent --add-port=443/tcp

sudo firewall-cmd --reload
sudo firewall-cmd --list-ports
```

### Step 4: Run Official Wazuh Installer with `-i` (Ignore OS Check)
The official Wazuh Quickstart installer checks for enterprise distributions (RHEL, Ubuntu, AlmaLinux). Because Fedora is an upstream community distribution, pass the `-i` (or `--ignore-check`) flag to allow the installer to proceed:
```bash
curl -sO https://packages.wazuh.com/4.14.10/wazuh-install.sh
chmod +x wazuh-install.sh
sudo bash ./wazuh-install.sh -a -i
```
> [!IMPORTANT]
> The installation script outputs your admin credentials in `./wazuh-install-files.tar`. Extract or inspect this archive to retrieve the web dashboard password:
> `sudo tar -xvf wazuh-install-files.tar`

### Step 5: Merge NetWatch Configuration Snippet
Use `scripts/merge-ossec-conf.sh` to safely merge `manager/ossec.conf.example` into `/var/ossec/etc/ossec.conf`:
```bash
sudo ./scripts/merge-ossec-conf.sh /var/ossec/etc/ossec.conf ./manager/ossec.conf.example
```
This script:
1. Creates a timestamped backup `/var/ossec/etc/ossec.conf.bak.<timestamp>`.
2. Inserts or replaces the NetWatch block (`<!-- BEGIN NETWATCH CONFIG -->` to `<!-- END NETWATCH CONFIG -->`) before `</ossec_config>`.
3. Validates XML syntax with `xmllint` and automatically rolls back if syntax errors occur.

### Step 6: Deploy Rules, Decoders, and CDB Lists
Copy NetWatch custom decoders and detection rules into the Wazuh manager directory:
```bash
# Decoders and detection rules
sudo cp ./manager/decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml
sudo cp ./manager/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml

# Operational directories and CDB lists
sudo mkdir -p /var/ossec/etc/lists /var/lib/netwatch /var/log/netwatch
sudo touch /var/ossec/etc/lists/blacklisted-ips
sudo touch /var/ossec/etc/lists/watchlist-ips
sudo cp ./manager/lists/allowlist.example /var/ossec/etc/lists/allowlist

sudo chown -R wazuh:wazuh /var/ossec/etc/lists /var/ossec/etc/decoders /var/ossec/etc/rules
sudo chmod 750 /var/lib/netwatch /var/log/netwatch

# Compile initial binary CDB lists (.cdb)
sudo /var/ossec/bin/wazuh-makelists
```

### Step 7: Active Response Scripts
NetWatch active response scripts are executed locally on the monitored agents:
- **Linux Agent**: `active-response/linux/netwatch-block.sh` is deployed to `/var/ossec/active-response/bin/netwatch-block.sh` (mode 750, root:ossec).
- **Windows Agent**: `active-response/windows/netwatch-block.ps1` is deployed to `C:\Program Files (x86)\ossec-agent\active-response\bin\netwatch-block.ps1`.
- Both scripts enforce permanent or timed firewall blocks and check allowlists before executing any block command.

### Step 8: Configure Systemd Timers
Deploy systemd service and timer units to schedule automated daily CTI feed ingestion and 5-minute watchlist evaluation:
```bash
sudo cp ./systemd/*.service /etc/systemd/system/
sudo cp ./systemd/*.timer /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now cti.timer
sudo systemctl enable --now watchlist.timer

# Verify timer schedules
systemctl list-timers | grep -E "cti|watchlist"
```

### Step 9: SELinux Considerations on Fedora
Fedora enables SELinux in Enforcing mode by default.
- If Wazuh daemons or Python timer jobs encounter file access denials, inspect audit logs:
  ```bash
  sudo ausearch -m avc -ts recent
  ```
- For initial lab validation in an isolated environment, SELinux may be placed into Permissive mode:
  ```bash
  sudo setenforce 0
  # To make persistent across reboots in lab only: edit /etc/selinux/config -> SELINUX=permissive
  ```

### Step 10: Restart and Verify Wazuh Manager
Restart the Wazuh Manager to apply all merged configurations, rules, and CDB lists:
```bash
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager
```

---

## 3. Ubuntu Endpoint Setup

From the Ubuntu endpoint, run `scripts/install-agent-linux.sh`. The Manager IP or hostname is a **required argument**:
```bash
sudo ./scripts/install-agent-linux.sh <MANAGER_IP_OR_HOSTNAME> [AGENT_NAME]
```
Example:
```bash
sudo ./scripts/install-agent-linux.sh 192.168.1.10 ubuntu-node01
```

Verify that the agent connects and registers with the manager:
```bash
sudo systemctl status wazuh-agent
sudo /var/ossec/bin/agent_control -l
```

---

## 4. Windows Endpoint Setup

Open an elevated Administrator PowerShell prompt on the Windows endpoint and run `scripts/install-agent-windows.ps1`. The Manager IP or hostname is a **required argument**:
```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\scripts\install-agent-windows.ps1 -ManagerHost "<MANAGER_IP_OR_HOSTNAME>" [-AgentName "<AGENT_NAME>"]
```
Example:
```powershell
.\scripts\install-agent-windows.ps1 -ManagerHost "192.168.1.10" -AgentName "win-node01"
```

Verify the Windows agent service:
```powershell
Get-Service -Name wazuh-agent
```

---

## 5. Offline Unit Testing

To verify all CTI ingestion, Watchlist parsing, and Active Response scripts without an active Wazuh cluster:
```bash
python3 -m pytest -o cache_dir=/tmp/pytest_cache -v tests/unit/
```
All unit tests execute with synthetic RFC 5737 test IP addresses and require zero external network access.
