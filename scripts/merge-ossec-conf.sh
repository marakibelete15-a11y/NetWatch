#!/usr/bin/env bash
# Purpose: Safely merge NetWatch configuration snippet into /var/ossec/etc/ossec.conf on Fedora. Runs on: Fedora Linux manager with root privileges.
# NetWatch Manager Setup (FR-2.5, FR-2.11, FR-4.1)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_CONF="${1:-/var/ossec/etc/ossec.conf}"
SNIPPET_FILE="${2:-${SCRIPT_DIR}/../manager/ossec.conf.example}"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    echo "Usage: $0 [TARGET_OSSEC_CONF] [SNIPPET_FILE]"
    echo "Merges the NetWatch configuration snippet into Wazuh manager ossec.conf before </ossec_config>."
    exit 0
fi

# Check permissions if modifying system ossec.conf
if [[ "${TARGET_CONF}" == /var/ossec/* && $EUID -ne 0 ]]; then
    echo "Error: Modifying ${TARGET_CONF} requires root privileges (run with sudo)." >&2
    exit 1
fi

if [[ ! -f "${TARGET_CONF}" ]]; then
    echo "Error: Target configuration file '${TARGET_CONF}' does not exist." >&2
    exit 1
fi

if [[ ! -f "${SNIPPET_FILE}" ]]; then
    echo "Error: Snippet configuration file '${SNIPPET_FILE}' does not exist." >&2
    exit 1
fi

# Create timestamped backup
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_FILE="${TARGET_CONF}.bak.${TIMESTAMP}"
echo "[*] Creating backup: ${BACKUP_FILE}"
cp -p "${TARGET_CONF}" "${BACKUP_FILE}"

# Merge snippet using Python for safe XML/string manipulation
python3 - << 'PY_MERGE' "$TARGET_CONF" "$SNIPPET_FILE" "$BACKUP_FILE"
import sys
import re

target_path = sys.argv[1]
snippet_path = sys.argv[2]
backup_path = sys.argv[3]

with open(target_path, "r", encoding="utf-8") as tf:
    target_text = tf.read()

with open(snippet_path, "r", encoding="utf-8") as sf:
    snippet_raw = sf.read()

marker_start = "<!-- BEGIN NETWATCH CONFIG -->"
marker_end = "<!-- END NETWATCH CONFIG -->"

if marker_start in snippet_raw and marker_end in snippet_raw:
    start_idx = snippet_raw.find(marker_start)
    end_idx = snippet_raw.find(marker_end) + len(marker_end)
    snippet_content = snippet_raw[start_idx:end_idx].strip()
else:
    lines = [
        line for line in snippet_raw.splitlines()
        if not line.strip().startswith("<!-- Purpose:")
        and not line.strip().startswith("<?xml")
        and not line.strip().startswith("<ossec_config>")
        and not line.strip().startswith("</ossec_config>")
    ]
    cleaned = "\n".join(lines).strip()
    snippet_content = f"{marker_start}\n{cleaned}\n{marker_end}"

pattern = re.compile(r"<!-- BEGIN NETWATCH CONFIG -->.*?<!-- END NETWATCH CONFIG -->", re.DOTALL)

if pattern.search(target_text):
    print("[*] Existing NetWatch configuration block detected. Updating in place...")
    new_conf = pattern.sub(snippet_content, target_text, count=1)
else:
    print("[*] Inserting NetWatch configuration snippet before </ossec_config>...")
    closing_tag = "</ossec_config>"
    idx = target_text.rfind(closing_tag)
    if idx == -1:
        print(f"Error: Could not find closing '{closing_tag}' in {target_path}", file=sys.stderr)
        sys.exit(1)
    new_conf = target_text[:idx] + "  " + snippet_content + "\n" + target_text[idx:]

with open(target_path, "w", encoding="utf-8") as tf:
    tf.write(new_conf)

PY_MERGE

# Validate XML syntax
echo "[*] Validating XML configuration syntax..."
VALID=true

if command -v xmllint &>/dev/null; then
    if ! xmllint --noout "${TARGET_CONF}" 2>&1; then
        echo "Error: xmllint validation failed on ${TARGET_CONF}." >&2
        VALID=false
    fi
else
    if ! python3 -c "import xml.etree.ElementTree as ET; ET.parse('${TARGET_CONF}')" 2>&1; then
        echo "Error: Python XML validation failed on ${TARGET_CONF}." >&2
        VALID=false
    fi
fi

if [[ -x /var/ossec/bin/wazuh-control && "${TARGET_CONF}" == "/var/ossec/etc/ossec.conf" ]]; then
    echo "[*] Running Wazuh control configtest..."
    if ! /var/ossec/bin/wazuh-control configtest 2>&1; then
        echo "Error: wazuh-control configtest failed." >&2
        VALID=false
    fi
fi

if [[ "${VALID}" != "true" ]]; then
    echo "[!] Restoring backup from ${BACKUP_FILE} due to validation failure..." >&2
    cp -fp "${BACKUP_FILE}" "${TARGET_CONF}"
    exit 1
fi

echo "[+] NetWatch configuration merged successfully into ${TARGET_CONF}."
echo "[+] Backup preserved at: ${BACKUP_FILE}"
echo ""
echo "[!] Remember to restart the Wazuh Manager to apply changes:"
echo "    systemctl restart wazuh-manager"
