#!/usr/bin/env bash
# Purpose: Guarded Active Response script for Linux endpoints using iptables/nftables. Runs on: Authorized Linux endpoint invoked by Wazuh agent.
# NetWatch Linux Active Response (FR-4.1 - FR-4.10, SR-5, SR-9)

set -o pipefail

LOG_FILE="/var/ossec/logs/active-responses.log"
STATE_FILE="/var/lib/netwatch/blocked-ips.json"
ALLOWLIST_FILE="/var/ossec/etc/lists/allowlist"
FALLBACK_ALLOWLIST="/etc/netwatch/allowlist"
LOCAL_ALLOWLIST="$(dirname "$0")/allowlist"

# Ensure directories exist
mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || true

log_message() {
    local action="$1"
    local ip="$2"
    local btype="$3"
    local rule="$4"
    local status="$5"
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local hostname
    hostname=$(hostname -s 2>/dev/null || echo "unknown-host")
    local entry="${ts} [netwatch-block] ENDPOINT=${hostname} ACTION=${action} IP=${ip} TYPE=${btype} RULE=${rule} STATUS=${status}"
    echo "${entry}" >> "${LOG_FILE}" 2>/dev/null || true
    logger -t netwatch-block "${entry}" 2>/dev/null || true
}

validate_ip_syntax() {
    local candidate="$1"
    # Reject empty or whitespace
    if [[ -z "${candidate}" ]]; then
        return 1
    fi
    # Strict IPv4 / IPv6 character validation (prevent shell injection SR-9)
    if [[ ! "${candidate}" =~ ^[0-9a-fA-F.:]+$ ]]; then
        return 1
    fi
    # If python3 is available, verify via ipaddress module
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "import ipaddress, sys; ipaddress.ip_address(sys.argv[1])" "${candidate}" 2>/dev/null
        return $?
    fi
    # Fallback IPv4 regex
    if [[ "${candidate}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        return 0
    fi
    return 1
}

is_allowlisted() {
    local ip="$1"
    # Never block loopback
    if [[ "${ip}" == "127.0.0.1" || "${ip}" == "::1" ]]; then
        return 0
    fi

    local target_allowlist=""
    if [[ -f "${ALLOWLIST_FILE}" ]]; then
        target_allowlist="${ALLOWLIST_FILE}"
    elif [[ -f "${FALLBACK_ALLOWLIST}" ]]; then
        target_allowlist="${FALLBACK_ALLOWLIST}"
    elif [[ -f "${LOCAL_ALLOWLIST}" ]]; then
        target_allowlist="${LOCAL_ALLOWLIST}"
    fi

    if [[ -z "${target_allowlist}" ]]; then
        return 1
    fi

    # If python3 is available, do subnet CIDR and IP matching
    if command -v python3 >/dev/null 2>&1; then
        python3 -c '
import ipaddress, sys
target_ip = ipaddress.ip_address(sys.argv[1])
allowlist_path = sys.argv[2]
try:
    with open(allowlist_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            try:
                if "/" in line:
                    net = ipaddress.ip_network(line, strict=False)
                    if target_ip in net:
                        sys.exit(0)
                else:
                    addr = ipaddress.ip_address(line)
                    if target_ip == addr:
                        sys.exit(0)
            except ValueError:
                continue
except Exception:
    pass
sys.exit(1)
' "${ip}" "${target_allowlist}"
        return $?
    fi

    # Fallback grep for exact match
    if grep -qE "^[[:space:]]*${ip}([[:space:]]|#|$)" "${target_allowlist}" 2>/dev/null; then
        return 0
    fi
    return 1
}

ensure_iptables_chains() {
    iptables -N NETWATCH-BLOCK 2>/dev/null || true
    iptables -C INPUT -j NETWATCH-BLOCK 2>/dev/null || iptables -I INPUT 1 -j NETWATCH-BLOCK
    iptables -C OUTPUT -j NETWATCH-BLOCK 2>/dev/null || iptables -I OUTPUT 1 -j NETWATCH-BLOCK
}

block_ip() {
    local ip="$1"
    local btype="$2"  # permanent or timed
    local rule="$3"

    if ! validate_ip_syntax "${ip}"; then
        log_message "add" "${ip}" "${btype}" "${rule}" "REJECTED_INVALID_SYNTAX"
        return 1
    fi

    if is_allowlisted "${ip}"; then
        log_message "add" "${ip}" "${btype}" "${rule}" "REFUSED_ALLOWLISTED"
        return 0
    fi

    ensure_iptables_chains

    # Inbound block
    iptables -C NETWATCH-BLOCK -s "${ip}" -j DROP 2>/dev/null || iptables -I NETWATCH-BLOCK 1 -s "${ip}" -j DROP

    # Outbound block for permanent blocks (Contract & FR-4.2)
    if [[ "${btype}" == "permanent" ]]; then
        iptables -C NETWATCH-BLOCK -d "${ip}" -j DROP 2>/dev/null || iptables -I NETWATCH-BLOCK 1 -d "${ip}" -j DROP
    fi

    # Update state file
    if command -v python3 >/dev/null 2>&1; then
        python3 -c '
import json, sys, os
state_file = sys.argv[1]
ip = sys.argv[2]
btype = sys.argv[3]
rule = sys.argv[4]
ts = sys.argv[5]

state = {}
if os.path.isfile(state_file):
    try:
        with open(state_file, "r") as f:
            state = json.load(f)
    except Exception:
        state = {}

state[ip] = {"ip": ip, "block_type": btype, "rule_id": rule, "timestamp": ts, "status": "blocked"}
os.makedirs(os.path.dirname(os.path.abspath(state_file)), exist_ok=True)
tmp_path = f"{state_file}.tmp"
with open(tmp_path, "w") as f:
    json.dump(state, f, indent=2)
os.replace(tmp_path, state_file)
' "${STATE_FILE}" "${ip}" "${btype}" "${rule}" "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" 2>/dev/null || true
    fi

    log_message "add" "${ip}" "${btype}" "${rule}" "SUCCESS"
    return 0
}

unblock_ip() {
    local ip="$1"
    local rule="${2:-manual}"

    if ! validate_ip_syntax "${ip}"; then
        return 1
    fi

    ensure_iptables_chains

    # Remove rules from chain
    iptables -D NETWATCH-BLOCK -s "${ip}" -j DROP 2>/dev/null || true
    iptables -D NETWATCH-BLOCK -d "${ip}" -j DROP 2>/dev/null || true

    # Update state file
    if command -v python3 >/dev/null 2>&1; then
        python3 -c '
import json, sys, os
state_file = sys.argv[1]
ip = sys.argv[2]
if os.path.isfile(state_file):
    try:
        with open(state_file, "r") as f:
            state = json.load(f)
        if ip in state:
            del state[ip]
            tmp_path = f"{state_file}.tmp"
            with open(tmp_path, "w") as f:
                json.dump(state, f, indent=2)
            os.replace(tmp_path, state_file)
    except Exception:
        pass
' "${STATE_FILE}" "${ip}" 2>/dev/null || true
    fi

    log_message "delete" "${ip}" "unblock" "${rule}" "SUCCESS"
    return 0
}

list_blocks() {
    echo "=== NetWatch Blocked IPs (State File: ${STATE_FILE}) ==="
    if [[ -f "${STATE_FILE}" ]] && command -v python3 >/dev/null 2>&1; then
        python3 -c '
import json, sys
try:
    with open(sys.argv[1], "r") as f:
        data = json.load(f)
        print(f"{"IP ADDRESS":<18} {"TYPE":<12} {"RULE":<8} {"TIMESTAMP":<22}")
        print("-" * 62)
        for ip, d in data.items():
            print(f"{ip:<18} {d.get(\"block_type\", \"\"):<12} {d.get(\"rule_id\", \"\"):<8} {d.get(\"timestamp\", \"\")[:19]:<22}")
except Exception as e:
    print(f"Error reading state file: {e}")
' "${STATE_FILE}"
    else
        iptables -L NETWATCH-BLOCK -v -n 2>/dev/null || echo "No active iptables rules in NETWATCH-BLOCK."
    fi
}

# --- CLI Mode Handling ---
case "$1" in
    list)
        list_blocks
        exit 0
        ;;
    unblock)
        if [[ -z "$2" ]]; then
            echo "Usage: $0 unblock <IP>"
            exit 1
        fi
        unblock_ip "$2" "manual_cli"
        echo "Successfully unblocked $2"
        exit 0
        ;;
    test-safe)
        if [[ -z "$2" ]]; then
            echo "Usage: $0 test-safe <IP>"
            exit 1
        fi
        TARGET_IP="$2"
        echo "Initiating 2-minute safe-test block on ${TARGET_IP}..."
        block_ip "${TARGET_IP}" "timed" "test-safe"
        # Schedule removal in 120 seconds in the background
        ( sleep 120 && unblock_ip "${TARGET_IP}" "test-safe-timeout" ) >/dev/null 2>&1 &
        echo "Safe test block active for 120 seconds. Will lift automatically."
        exit 0
        ;;
esac

# --- Wazuh Active Response JSON Stdin Mode ---
STDIN_INPUT=$(cat)
if [[ -z "${STDIN_INPUT}" ]]; then
    echo "NetWatch Active Response: Expected JSON input on stdin or CLI command."
    exit 0
fi

# Parse JSON using python3 or sed/grep
COMMAND=""
SRC_IP=""
RULE_ID=""

if command -v python3 >/dev/null 2>&1; then
    PARSED=$(python3 -c '
import json, sys
try:
    data = json.loads(sys.argv[1])
    cmd = data.get("command", "")
    alert = data.get("parameters", {}).get("alert", {})
    rule_id = str(alert.get("rule", {}).get("id", ""))
    
    srcip = alert.get("data", {}).get("srcip") if isinstance(alert.get("data"), dict) else None
    if not srcip:
        srcip = alert.get("srcip")
    print(f"{cmd}|{srcip or \"\"}|{rule_id}")
except Exception:
    sys.exit(1)
' "${STDIN_INPUT}" 2>/dev/null)
    if [[ $? -eq 0 ]]; then
        IFS='|' read -r COMMAND SRC_IP RULE_ID <<< "${PARSED}"
    fi
fi

# Fallback basic extraction if python was unavailable
if [[ -z "${SRC_IP}" ]]; then
    COMMAND=$(echo "${STDIN_INPUT}" | grep -o '"command"[[:space:]]*:[[:space:]]*"[^"]*"' | cut -d'"' -f4)
    SRC_IP=$(echo "${STDIN_INPUT}" | grep -o '"srcip"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n1 | cut -d'"' -f4)
    RULE_ID=$(echo "${STDIN_INPUT}" | grep -o '"id"[[:space:]]*:[[:space:]]*[0-9]*' | head -n1 | tr -dc '0-9')
fi

if [[ -z "${SRC_IP}" ]]; then
    log_message "error" "UNKNOWN" "none" "none" "PARSE_FAILED_NO_SRCIP"
    exit 0
fi

# Determine block type according to NetWatch Contract:
# Rule 100111: Timed block
# Rules 100100, 100112, 100121: Permanent block
BLOCK_TYPE="permanent"
if [[ "${RULE_ID}" == "100111" ]]; then
    BLOCK_TYPE="timed"
fi

if [[ "${COMMAND}" == "add" ]]; then
    block_ip "${SRC_IP}" "${BLOCK_TYPE}" "${RULE_ID}"
elif [[ "${COMMAND}" == "delete" ]]; then
    unblock_ip "${SRC_IP}" "${RULE_ID}"
else
    log_message "unknown" "${SRC_IP}" "${BLOCK_TYPE}" "${RULE_ID}" "UNKNOWN_COMMAND_${COMMAND}"
fi

exit 0
