#!/usr/bin/env bash
# Purpose: Safely merge NetWatch configuration snippet into /var/ossec/etc/ossec.conf on Fedora. Runs on: Fedora Linux manager with root privileges.
# NetWatch Manager Setup (FR-2.5, FR-2.11, FR-4.1)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_CONF="${1:-/var/ossec/etc/ossec.conf}"
SNIPPET_FILE="${2:-${SCRIPT_DIR}/../manager/ossec.conf.example}"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    echo "Usage: $0 [TARGET_OSSEC_CONF] [SNIPPET_FILE]"
    echo "Appends or updates the NetWatch configuration snippet as an <ossec_config> block in ossec.conf."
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
python3 - << 'PY_MERGE' "$TARGET_CONF" "$SNIPPET_FILE"
import sys
import re

target_path = sys.argv[1]
snippet_path = sys.argv[2]

with open(target_path, "r", encoding="utf-8") as tf:
    target_text = tf.read()

with open(snippet_path, "r", encoding="utf-8") as sf:
    snippet_raw = sf.read()

marker_start = "<!-- BEGIN NETWATCH CONFIG -->"
marker_end = "<!-- END NETWATCH CONFIG -->"

if marker_start in snippet_raw and marker_end in snippet_raw:
    start_idx = snippet_raw.find(marker_start)
    end_idx = snippet_raw.find(marker_end) + len(marker_end)
    raw_block = snippet_raw[start_idx:end_idx].strip()
    inner = raw_block[len(marker_start):-len(marker_end)].strip()
    if not inner.startswith("<ossec_config>"):
        inner = f"<ossec_config>\n{inner}\n</ossec_config>"
    snippet_content = f"{marker_start}\n{inner}\n{marker_end}"
else:
    lines = [
        line for line in snippet_raw.splitlines()
        if not line.strip().startswith("<!-- Purpose:")
        and not line.strip().startswith("<?xml")
    ]
    inner = "\n".join(lines).strip()
    if not inner.startswith("<ossec_config>"):
        inner = f"<ossec_config>\n{inner}\n</ossec_config>"
    snippet_content = f"{marker_start}\n{inner}\n{marker_end}"

pattern = re.compile(r"<!-- BEGIN NETWATCH CONFIG -->.*?<!-- END NETWATCH CONFIG -->", re.DOTALL)

if pattern.search(target_text):
    print("[*] Existing NetWatch configuration block detected. Updating in place...")
    new_conf = pattern.sub(snippet_content, target_text, count=1)
else:
    print("[*] Appending NetWatch configuration block to the end of the file...")
    new_conf = target_text.rstrip() + "\n\n" + snippet_content + "\n"

with open(target_path, "w", encoding="utf-8") as tf:
    tf.write(new_conf)

PY_MERGE

# Validate XML syntax (handling multi-root ossec.conf via temporary root)
echo "[*] Validating XML configuration syntax..."
VALID=true

if command -v xmllint &>/dev/null; then
    if ! (echo "<root>"; cat "${TARGET_CONF}"; echo "</root>") | xmllint --noout - 2>&1; then
        echo "Error: xmllint validation failed on ${TARGET_CONF}." >&2
        VALID=false
    fi
else
    if ! python3 -c "import xml.etree.ElementTree as ET, sys; ET.fromstring('<root>\n' + open(sys.argv[1], encoding='utf-8').read() + '\n</root>')" "${TARGET_CONF}" 2>&1; then
        echo "Error: Python XML validation failed on ${TARGET_CONF}." >&2
        VALID=false
    fi
fi

if [[ -x /var/ossec/bin/wazuh-analysisd ]]; then
    echo "[*] Running Wazuh analysisd configuration test (/var/ossec/bin/wazuh-analysisd -t)..."
    set +e
    ANALYSISD_OUTPUT=$(/var/ossec/bin/wazuh-analysisd -t 2>&1)
    ANALYSISD_RC=$?
    set -e
    echo "${ANALYSISD_OUTPUT}"
    if [[ ${ANALYSISD_RC} -ne 0 ]] || echo "${ANALYSISD_OUTPUT}" | grep -E -q "ERROR:|CRITICAL:"; then
        echo "Error: wazuh-analysisd reported configuration errors." >&2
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
