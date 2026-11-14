#!/usr/bin/env bash
# Purpose: Installation script for Wazuh Manager and NetWatch extensions. Runs on: Supported Linux manager host with administrator approval.
# NetWatch Core Manager Setup (FR-1.1, FR-7.2, SR-2, SR-7)

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "[!] This script must be run as root (or via sudo)."
    exit 1
fi

echo "=== NetWatch Manager Installation ==="

# 1. Update package lists and install dependencies
echo "[*] Installing prerequisite packages..."
apt-get update -y
apt-get install -y curl apt-transport-https gnupg2 lsb-release python3 python3-pip python3-yaml python3-requests iptables

# 2. Official Wazuh Quickstart / Assistant Installation
# Wraps the official Wazuh installation script without custom reimplementation
WAZUH_VERSION="4.8"
if ! systemctl is-active --quiet wazuh-manager; then
    echo "[*] Downloading official Wazuh installation assistant..."
    curl -sO https://packages.wazuh.com/${WAZUH_VERSION}/wazuh-install.sh
    chmod +x wazuh-install.sh
    echo "[*] Executing official Wazuh quickstart installer..."
    bash ./wazuh-install.sh -a
    echo "[+] Wazuh manager installation completed."
else
    echo "[+] Wazuh manager is already installed and active."
fi

# 3. Create NetWatch Data and Log Directories
echo "[*] Creating NetWatch operational directories..."
mkdir -p /var/ossec/etc/lists
mkdir -p /var/lib/netwatch
mkdir -p /var/log/netwatch
mkdir -p /opt/netwatch/cti
mkdir -p /opt/netwatch/watchlist

chown -R wazuh:wazuh /var/ossec/etc/lists 2>/dev/null || true
chmod 750 /var/lib/netwatch
chmod 750 /var/log/netwatch

# 4. Deploy NetWatch Decoders and Rules
NETWATCH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "[*] Deploying NetWatch decoders and rules from ${NETWATCH_ROOT}..."

if [[ -f "${NETWATCH_ROOT}/manager/decoders/local_decoder.xml" ]]; then
    cp -f "${NETWATCH_ROOT}/manager/decoders/local_decoder.xml" /var/ossec/etc/decoders/local_decoder.xml
    chown wazuh:wazuh /var/ossec/etc/decoders/local_decoder.xml
fi

if [[ -f "${NETWATCH_ROOT}/manager/rules/local_rules.xml" ]]; then
    cp -f "${NETWATCH_ROOT}/manager/rules/local_rules.xml" /var/ossec/etc/rules/local_rules.xml
    chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
fi

# 5. Initialize CDB Lists
touch /var/ossec/etc/lists/blacklisted-ips
touch /var/ossec/etc/lists/watchlist-ips
touch /var/ossec/etc/lists/allowlist
chown wazuh:wazuh /var/ossec/etc/lists/*

if [[ -x /var/ossec/bin/wazuh-makelists ]]; then
    echo "[*] Compiling initial Wazuh CDB lists..."
    /var/ossec/bin/wazuh-makelists || true
fi

# 6. Deploy Systemd Services and Timers
echo "[*] Installing NetWatch CTI and Watchlist systemd services..."
cp -f "${NETWATCH_ROOT}/systemd/"*.service /etc/systemd/system/
cp -f "${NETWATCH_ROOT}/systemd/"*.timer /etc/systemd/system/

systemctl daemon-reload
systemctl enable --now cti.timer
systemctl enable --now watchlist.timer

echo "[+] NetWatch Manager setup complete. Check dashboard credentials in wazuh-install-files.tar."
echo "[!] IMPORTANT (SR-2): Remember to change all default administrator credentials before production use."
