#!/usr/bin/env bash
# Purpose: Installation script for Wazuh Agent on Ubuntu Linux. Runs on: Ubuntu Linux endpoint with root/sudo.
# NetWatch Linux Endpoint Setup (FR-1.2, FR-1.3, FR-1.4, FR-1.5, FR-4.6)

set -euo pipefail

if [[ $# -lt 1 || -z "${1:-}" || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    echo "Error: Missing required argument: Manager IP or hostname." >&2
    echo "Usage: $0 <MANAGER_IP_OR_HOSTNAME> [AGENT_NAME]" >&2
    exit 1
fi

if [[ $EUID -ne 0 ]]; then
    echo "[!] This script must be run as root (or via sudo)." >&2
    exit 1
fi

MANAGER_HOST="$1"
AGENT_NAME="${2:-$(hostname -s)}"
AGENT_GROUP="linux-endpoints"

echo "=== Installing Wazuh Agent for NetWatch ==="
echo "Target Manager: ${MANAGER_HOST}"
echo "Agent Name:     ${AGENT_NAME}"
echo "Agent Group:    ${AGENT_GROUP}"

# 1. Install official Wazuh GPG key and APT repository
echo "[*] Adding official Wazuh repository..."
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list

apt-get update -y

# 2. Install Wazuh agent package with enrollment environment variables
echo "[*] Installing wazuh-agent package..."
WAZUH_MANAGER="${MANAGER_HOST}" \
WAZUH_AGENT_GROUP="${AGENT_GROUP}" \
WAZUH_AGENT_NAME="${AGENT_NAME}" \
apt-get install -y wazuh-agent auditd iptables

# 3. Deploy NetWatch Active Response script
NETWATCH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p /var/ossec/active-response/bin
mkdir -p /var/lib/netwatch

if [[ -f "${NETWATCH_ROOT}/active-response/linux/netwatch-block.sh" ]]; then
    cp -f "${NETWATCH_ROOT}/active-response/linux/netwatch-block.sh" /var/ossec/active-response/bin/netwatch-block.sh
    chmod 750 /var/ossec/active-response/bin/netwatch-block.sh
    chown root:ossec /var/ossec/active-response/bin/netwatch-block.sh 2>/dev/null || chown root:root /var/ossec/active-response/bin/netwatch-block.sh
fi

# 4. Deploy Allowlist
if [[ -f "${NETWATCH_ROOT}/active-response/allowlist.example" ]]; then
    mkdir -p /var/ossec/etc/lists
    cp -n "${NETWATCH_ROOT}/active-response/allowlist.example" /var/ossec/etc/lists/allowlist
fi

# 5. Enable and start services
echo "[*] Starting Wazuh Agent service..."
systemctl daemon-reload
systemctl enable --now wazuh-agent

echo "[+] Wazuh Agent installed and registered to group '${AGENT_GROUP}'."
