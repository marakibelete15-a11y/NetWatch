#!/usr/bin/env bash
# Purpose: Installation script for Wazuh Manager and NetWatch extensions on Fedora. Runs on: Fedora Linux manager host with administrator approval.
# NetWatch Core Manager Setup for Fedora (FR-1.1, FR-7.2, SR-2, SR-7)

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "[!] This script must be run as root (or via sudo)."
    exit 1
fi

echo "=== NetWatch Manager Installation (Fedora) ==="

# Note on SELinux:
# Fedora enforces SELinux by default. If Wazuh manager or custom python services encounter
# access denials during lab testing, inspect logs with 'ausearch -m avc -ts recent'
# or temporarily set SELinux to permissive mode for lab validation ('setenforce 0' and edit /etc/selinux/config).

# 1. Update system and install dependencies using dnf
echo "[*] Installing prerequisite packages via dnf..."
dnf install -y curl tar python3 python3-pip python3-pyyaml python3-requests firewalld libxml2 nftables

# 2. Configure firewalld ports (1514, 1515, 55000, 443)
echo "[*] Configuring firewalld rules for Wazuh Manager ports..."
systemctl enable --now firewalld || true
if systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port=1514/tcp   # Agent event traffic
    firewall-cmd --permanent --add-port=1515/tcp   # Agent enrollment
    firewall-cmd --permanent --add-port=55000/tcp  # Wazuh REST API
    firewall-cmd --permanent --add-port=443/tcp    # Wazuh Dashboard (HTTPS)
    firewall-cmd --reload
    echo "[+] Firewalld ports 1514, 1515, 55000, 443 opened successfully."
else
    echo "[!] firewalld is not active; make sure to open ports 1514, 1515, 55000, and 443 manually."
fi

# 3. Official Wazuh Quickstart Installation with -i (ignore OS check) for Fedora
WAZUH_VERSION="4.14.10"
if ! systemctl is-active --quiet wazuh-manager; then
    echo "[*] Downloading official Wazuh installation assistant..."
    curl -sO https://packages.wazuh.com/${WAZUH_VERSION}/wazuh-install.sh
    chmod +x wazuh-install.sh
    echo "[*] Executing official Wazuh installer with -a (all-in-one) and -i (ignore OS check for Fedora)..."
    bash ./wazuh-install.sh -a -i
    echo "[+] Wazuh manager installation completed."
else
    echo "[+] Wazuh manager is already installed and active."
fi

# 4. Create NetWatch Data and Log Directories
echo "[*] Creating NetWatch operational directories..."
mkdir -p /var/ossec/etc/lists
mkdir -p /var/lib/netwatch
mkdir -p /var/log/netwatch
mkdir -p /opt/netwatch/cti
mkdir -p /opt/netwatch/watchlist

chown -R wazuh:wazuh /var/ossec/etc/lists 2>/dev/null || true
chown -R root:ossec /opt/netwatch/cti /opt/netwatch/watchlist 2>/dev/null || true
chmod 750 /var/lib/netwatch
chmod 750 /var/log/netwatch

# 5. Deploy NetWatch Decoders and Rules
NETWATCH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "[*] Deploying NetWatch decoders and rules from ${NETWATCH_ROOT}..."

BACKUP_DIR="/var/ossec/etc/netwatch-backups/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

for file in \
    /var/ossec/etc/rules/netwatch_rules.xml \
    /var/ossec/etc/decoders/netwatch_decoders.xml
do
    if [[ -f "$file" ]]; then
        cp -a "$file" "$BACKUP_DIR/"
    fi
done

if [[ -f "${NETWATCH_ROOT}/manager/decoders/local_decoder.xml" ]]; then
    install -o wazuh -g wazuh -m 660 \
        "${NETWATCH_ROOT}/manager/decoders/local_decoder.xml" \
        /var/ossec/etc/decoders/netwatch_decoders.xml
fi

if [[ -f "${NETWATCH_ROOT}/manager/rules/local_rules.xml" ]]; then
    install -o wazuh -g wazuh -m 660 \
        "${NETWATCH_ROOT}/manager/rules/local_rules.xml" \
        /var/ossec/etc/rules/netwatch_rules.xml
fi

echo "[+] NetWatch rules and decoders deployed."

# 5b. Deploy NetWatch CTI and watchlist Python packages
if [[ -d "${NETWATCH_ROOT}/cti" ]]; then
    cp -a "${NETWATCH_ROOT}/cti" /opt/netwatch/
fi
if [[ -d "${NETWATCH_ROOT}/watchlist" ]]; then
    cp -a "${NETWATCH_ROOT}/watchlist" /opt/netwatch/
fi
mkdir -p /opt/netwatch/scripts
if [[ -f "${NETWATCH_ROOT}/scripts/netwatch-firewall-restore.sh" ]]; then
    install -m 750 "${NETWATCH_ROOT}/scripts/netwatch-firewall-restore.sh" /opt/netwatch/scripts/netwatch-firewall-restore.sh
fi
mkdir -p /etc/netwatch
if [[ -f "${NETWATCH_ROOT}/cti/config.yaml" ]]; then
    cp -n "${NETWATCH_ROOT}/cti/config.yaml" /etc/netwatch/cti.yaml
elif [[ -f "${NETWATCH_ROOT}/cti/config.example.yaml" ]]; then
    cp "${NETWATCH_ROOT}/cti/config.example.yaml" /etc/netwatch/cti.yaml
fi
if [[ -f "${NETWATCH_ROOT}/manager/netwatch.conf.example" ]]; then
    cp -n "${NETWATCH_ROOT}/manager/netwatch.conf.example" /etc/netwatch/netwatch.conf
fi
cp -n "${NETWATCH_ROOT}/manager/lists/allowlist" /var/ossec/etc/lists/allowlist 2>/dev/null || cp -n "${NETWATCH_ROOT}/manager/lists/allowlist.example" /var/ossec/etc/lists/allowlist 2>/dev/null || true

# 6. Initialize CDB Lists
touch /var/ossec/etc/lists/blacklisted-ips
touch /var/ossec/etc/lists/watchlist-ips
touch /var/ossec/etc/lists/allowlist
chown wazuh:wazuh /var/ossec/etc/lists/* 2>/dev/null || true

if [[ -x /var/ossec/bin/wazuh-makelists ]]; then
    echo "[*] Compiling initial Wazuh CDB lists..."
    /var/ossec/bin/wazuh-makelists || true
fi

# 7. Merge NetWatch Configuration Snippet into ossec.conf
if [[ -f /var/ossec/etc/ossec.conf && -x "${NETWATCH_ROOT}/scripts/merge-ossec-conf.sh" ]]; then
    echo "[*] Merging NetWatch configuration snippet into /var/ossec/etc/ossec.conf..."
    "${NETWATCH_ROOT}/scripts/merge-ossec-conf.sh" /var/ossec/etc/ossec.conf "${NETWATCH_ROOT}/manager/ossec.conf.example" || exit 1
fi

# 8. Deploy Systemd Services and Timers
echo "[*] Installing NetWatch CTI and Watchlist systemd services..."
cp -f "${NETWATCH_ROOT}/systemd/"*.service /etc/systemd/system/
cp -f "${NETWATCH_ROOT}/systemd/"*.timer /etc/systemd/system/

systemctl daemon-reload
systemctl enable --now cti.timer
systemctl enable --now watchlist.timer

# 8b. Deploy Active Response firewall state restoration
if [[ -f "${NETWATCH_ROOT}/systemd/netwatch-firewall-restore.service" ]]; then
    cp -f "${NETWATCH_ROOT}/systemd/netwatch-firewall-restore.service" /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now netwatch-firewall-restore.service
fi

# 9. Restart Wazuh Manager
if systemctl is-active --quiet wazuh-manager; then
    echo "[*] Restarting Wazuh Manager service to apply rules and lists..."
    systemctl restart wazuh-manager || true
fi

echo "[+] NetWatch Manager setup complete. Check dashboard credentials in wazuh-install-files.tar."
echo "[!] IMPORTANT (SR-2): Remember to change all default administrator credentials before production use."
