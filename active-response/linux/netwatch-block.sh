#!/usr/bin/env bash
# Purpose: Guarded Active Response script for Linux endpoints using iptables/nftables. Runs on: Authorized Linux endpoint invoked by Wazuh agent.
# NetWatch Linux Active Response (FR-4.1 - FR-4.10, SR-5, SR-9)

set -o pipefail

if [[ "$(uname -s 2>/dev/null)" != "Linux" ]]; then
    echo "Refusing: Linux Active Response script invoked on non-Linux host" >&2
    exit 1
fi

LOG_FILE="${NETWATCH_LOG_FILE:-/var/ossec/logs/active-responses.log}"
STATE_FILE="${NETWATCH_STATE_FILE:-/var/lib/netwatch/blocked-ips.json}"
ALLOWLIST_FILE="${NETWATCH_ALLOWLIST_FILE:-/var/ossec/etc/lists/allowlist}"
FALLBACK_ALLOWLIST="${NETWATCH_FALLBACK_ALLOWLIST:-/etc/netwatch/allowlist}"
LOCAL_ALLOWLIST="${NETWATCH_LOCAL_ALLOWLIST:-$(dirname "$0")/allowlist}"

# Centrailized built-in manager protection.  The administrator may change this
# in /etc/netwatch/netwatch.conf or by setting NETWATCH_MANAGER_IP.
MANAGER_IP="${NETWATCH_MANAGER_IP:-}"
if [[ -z "${MANAGER_IP}" && -f /etc/netwatch/netwatch.conf ]]; then
    # shellcheck disable=SC1091
    source /etc/netwatch/netwatch.conf
fi
MANAGER_IP="${NETWATCH_MANAGER_IP:-${MANAGER_IP:-10.54.175.191}}"

FIREWALL_BACKEND="${NETWATCH_FIREWALL_BACKEND:-}"
if [[ -z "${FIREWALL_BACKEND}" ]]; then
    if command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
        FIREWALL_BACKEND="nft"
    elif command -v iptables >/dev/null 2>&1; then
        FIREWALL_BACKEND="iptables"
    else
        FIREWALL_BACKEND="none"
    fi
fi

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
    [[ -n "${candidate}" ]] || return 1
    [[ "${candidate}" =~ ^[0-9A-Fa-f.:/]+$ ]] || return 1
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import ipaddress, sys
candidate=sys.argv[1]
try:
    ipaddress.ip_network(candidate, strict=False)
except ValueError:
    sys.exit(1)
' "${candidate}" 2>/dev/null
        return $?
    fi
    [[ "${candidate}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$ ]]
}

is_allowlisted() {
    local ip="$1"

    if [[ "${ip}" == "127.0.0.1" || "${ip}" == "::1" || "${ip}" == "0.0.0.0" || "${ip}" == "::" ]]; then
        return 0
    fi

    if [[ -n "${MANAGER_IP}" && "${ip}" == "${MANAGER_IP}" ]]; then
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

ensure_firewall_backend() {
    [[ "${FIREWALL_BACKEND}" != "none" ]]
}

ensure_nft_chain() {
    nft list table inet netwatch >/dev/null 2>&1 || nft add table inet netwatch || return 1
    nft list chain inet netwatch input >/dev/null 2>&1 || nft add chain inet netwatch input "{ type filter hook input priority 0; policy accept; }" || return 1
    nft list chain inet netwatch output >/dev/null 2>&1 || nft add chain inet netwatch output "{ type filter hook output priority 0; policy accept; }" || return 1
}

ensure_iptables_chains() {
    iptables -N NETWATCH-BLOCK 2>/dev/null || iptables -L NETWATCH-BLOCK >/dev/null 2>&1 || return 1
    iptables -C INPUT -j NETWATCH-BLOCK 2>/dev/null || iptables -I INPUT 1 -j NETWATCH-BLOCK || return 1
    iptables -C OUTPUT -j NETWATCH-BLOCK 2>/dev/null || iptables -I OUTPUT 1 -j NETWATCH-BLOCK || return 1
}

block_ip() {
    local ip="$1"
    local btype="$2"
    local rule="$3"

    if [[ "${btype}" != "permanent" && "${btype}" != "timed" ]]; then
        log_message "add" "${ip}" "${btype}" "${rule}" "REJECTED_BLOCK_TYPE"
        return 1
    fi

    if ! validate_ip_syntax "${ip}"; then
        log_message "add" "${ip}" "${btype}" "${rule}" "REJECTED_INVALID_SYNTAX"
        return 1
    fi

    if is_allowlisted "${ip}"; then
        log_message "add" "${ip}" "${btype}" "${rule}" "REFUSED_ALLOWLISTED"
        return 0
    fi

    if ! ensure_firewall_backend; then
        log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_NO_FIREWALL_BACKEND"
        return 1
    fi

    if [[ "${FIREWALL_BACKEND}" == "nft" ]]; then
        ensure_nft_chain || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_SETUP"; return 1; }
        if nft list chain inet netwatch input 2>/dev/null | grep -Fq "${ip}"; then
            :
        elif [[ "${ip}" == *:* ]]; then
            nft add rule inet netwatch input ip6 saddr "${ip}" drop 2>/dev/null || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_RULE"; return 1; }
        else
            nft add rule inet netwatch input ip saddr "${ip}" drop 2>/dev/null || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_RULE"; return 1; }
        fi
        if [[ "${btype}" == "permanent" ]]; then
            if nft list chain inet netwatch output 2>/dev/null | grep -Fq "${ip}"; then
                :
            elif [[ "${ip}" == *:* ]]; then
                nft add rule inet netwatch output ip6 daddr "${ip}" drop 2>/dev/null || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_RULE"; return 1; }
            else
                nft add rule inet netwatch output ip daddr "${ip}" drop 2>/dev/null || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_RULE"; return 1; }
            fi
        fi
    else
        ensure_iptables_chains || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_SETUP"; return 1; }
        iptables -C NETWATCH-BLOCK -s "${ip}" -j DROP 2>/dev/null || iptables -I NETWATCH-BLOCK 1 -s "${ip}" -j DROP || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_RULE"; return 1; }
        if [[ "${btype}" == "permanent" ]]; then
            iptables -C NETWATCH-BLOCK -d "${ip}" -j DROP 2>/dev/null || iptables -I NETWATCH-BLOCK 1 -d "${ip}" -j DROP || { log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_FIREWALL_RULE"; return 1; }
        fi
    fi

    if ! command -v python3 >/dev/null 2>&1; then
        log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_STATE_PYTHON_UNAVAILABLE"
        return 1
    fi

    python3 -c '
import datetime, json, os, sys
state_file = sys.argv[1]
ip = sys.argv[2]
btype = sys.argv[3]
rule = sys.argv[4]
ts = sys.argv[5]
state = {}
if os.path.isfile(state_file):
    try:
        with open(state_file, "r", encoding="utf-8") as f:
            state = json.load(f)
        if not isinstance(state, dict):
            raise SystemExit(2)
    except (json.JSONDecodeError, OSError):
        raise SystemExit(2)
expires_at = None
if btype == "timed":
    expires_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=3)).isoformat(timespec="seconds").replace("+00:00", "Z")
state[ip] = {"ip": ip, "block_type": btype, "rule_id": rule, "timestamp": ts, "expires_at": expires_at, "status": "blocked"}
os.makedirs(os.path.dirname(os.path.abspath(state_file)), exist_ok=True)
tmp_path = f"{state_file}.tmp"
with open(tmp_path, "w", encoding="utf-8") as f:
    json.dump(state, f, indent=2)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp_path, state_file)
' "${STATE_FILE}" "${ip}" "${btype}" "${rule}" "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" 2>/dev/null
    if [[ $? -ne 0 ]]; then
        log_message "add" "${ip}" "${btype}" "${rule}" "FAILED_STATE_UPDATE"
        return 1
    fi

    log_message "add" "${ip}" "${btype}" "${rule}" "SUCCESS"
    return 0
}

unblock_ip() {
    local ip="$1"
    local rule="${2:-manual}"

    if ! validate_ip_syntax "${ip}"; then
        log_message "delete" "${ip}" "unblock" "${rule}" "REJECTED_INVALID_SYNTAX"
        return 1
    fi

    if [[ "${FIREWALL_BACKEND}" == "nft" ]]; then
        ensure_nft_chain >/dev/null 2>&1 || { log_message "delete" "${ip}" "unblock" "${rule}" "FAILED_FIREWALL_SETUP"; return 1; }
        for chain in input output; do
            if nft list chain inet netwatch "${chain}" >/dev/null 2>&1; then
                mapfile -t handles < <(nft -a list chain inet netwatch "${chain}" 2>/dev/null | awk -v ip="${ip}" '$0 ~ ip {for (i=1;i<=NF;i++) if ($i == "handle") print $(i+1)}')
                for handle in "${handles[@]}"; do
                    nft delete rule inet netwatch "${chain}" handle "${handle}" 2>/dev/null || { log_message "delete" "${ip}" "unblock" "${rule}" "FAILED_FIREWALL_RULE"; return 1; }
                done
            fi
        done
    else
        ensure_iptables_chains >/dev/null 2>&1 || { log_message "delete" "${ip}" "unblock" "${rule}" "FAILED_FIREWALL_SETUP"; return 1; }
        iptables -D NETWATCH-BLOCK -s "${ip}" -j DROP 2>/dev/null || iptables -C NETWATCH-BLOCK -s "${ip}" -j DROP 2>/dev/null
        iptables -D NETWATCH-BLOCK -d "${ip}" -j DROP 2>/dev/null || iptables -C NETWATCH-BLOCK -d "${ip}" -j DROP 2>/dev/null
    fi

    if ! command -v python3 >/dev/null 2>&1; then
        log_message "delete" "${ip}" "unblock" "${rule}" "FAILED_STATE_PYTHON_UNAVAILABLE"
        return 1
    fi

    python3 -c '
import json, os, sys
state_file = sys.argv[1]
ip = sys.argv[2]
if not os.path.isfile(state_file):
    raise SystemExit(0)
try:
    with open(state_file, "r", encoding="utf-8") as f:
        state = json.load(f)
    if not isinstance(state, dict):
        raise SystemExit(2)
except (json.JSONDecodeError, OSError):
    raise SystemExit(2)
if ip in state:
    del state[ip]
    tmp_path = f"{state_file}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, state_file)
' "${STATE_FILE}" "${ip}" 2>/dev/null
    state_rc=$?
    if [[ ${state_rc} -ne 0 ]]; then
        log_message "delete" "${ip}" "unblock" "${rule}" "FAILED_STATE_UPDATE"
        return 1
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
        if unblock_ip "$2" "manual_cli"; then
            echo "Successfully unblocked $2"
            exit 0
        fi
        echo "Failed to unblock $2" >&2
        exit 1
        ;;
    test-safe)
        if [[ -z "$2" ]]; then
            echo "Usage: $0 test-safe <IP>"
            exit 1
        fi
        TARGET_IP="$2"
        echo "Initiating 2-minute safe-test block on ${TARGET_IP}..."
        if ! block_ip "${TARGET_IP}" "timed" "test-safe"; then
            echo "Failed to create safe-test block" >&2
            exit 1
        fi
        if command -v systemd-run >/dev/null 2>&1; then
            safe_unit="netwatch-expire-$(printf '%s' "${TARGET_IP}" | sha256sum | cut -c1-12)"
            systemd-run --unit="${safe_unit}" --on-active=120 --timer-property=AccuracySec=1s "${0}" unblock "${TARGET_IP}" test-safe-timeout >/dev/null 2>&1 || { log_message "add" "${TARGET_IP}" "timed" "test-safe" "FAILED_EXPIRATION_TIMER"; return 1; }
        else
            log_message "add" "${TARGET_IP}" "timed" "test-safe" "FAILED_EXPIRATION_TIMER_UNAVAILABLE"
            return 1
        fi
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
    exit 1
fi

# Determine block type according to NetWatch Contract:
# Rule 100111: Timed block
# Rules 100100, 100112, 100121: Permanent block
BLOCK_TYPE="permanent"
if [[ "${RULE_ID}" == "100111" ]]; then
    BLOCK_TYPE="timed"
fi

if [[ "${COMMAND}" == "add" ]]; then
    if ! block_ip "${SRC_IP}" "${BLOCK_TYPE}" "${RULE_ID}"; then
        exit 1
    fi
    if [[ "${BLOCK_TYPE}" == "timed" && -n "${SRC_IP}" ]] && command -v systemd-run >/dev/null 2>&1; then
        safe_unit="netwatch-expire-$(printf '%s' "${SRC_IP}" | sha256sum | cut -c1-12)"
        systemd-run --unit="${safe_unit}" --on-active=180 --timer-property=AccuracySec=1s "${0}" unblock "${SRC_IP}" "${RULE_ID}-timeout" >/dev/null 2>&1 || log_message "add" "${SRC_IP}" "timed" "${RULE_ID}" "FAILED_EXPIRATION_TIMER"
    fi
elif [[ "${COMMAND}" == "delete" ]]; then
    if ! unblock_ip "${SRC_IP}" "${RULE_ID}"; then
        exit 1
    fi
else
    log_message "unknown" "${SRC_IP}" "${BLOCK_TYPE}" "${RULE_ID}" "UNKNOWN_COMMAND_${COMMAND}"
    exit 1
fi

exit 0
