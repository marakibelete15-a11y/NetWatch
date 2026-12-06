#!/usr/bin/env bash
set -euo pipefail

STATE_FILE="${NETWATCH_STATE_FILE:-/var/lib/netwatch/blocked-ips.json}"
SCRIPT="${NETWATCH_BLOCK_SCRIPT:-/var/ossec/active-response/bin/netwatch-block.sh}"
ALLOWLIST="${NETWATCH_ALLOWLIST_FILE:-/var/ossec/etc/lists/allowlist}"
CONFIG="${NETWATCH_CONFIG_FILE:-/etc/netwatch/netwatch.conf}"

[[ -f "$STATE_FILE" ]] || exit 0
[[ -x "$SCRIPT" ]] || { echo "NetWatch restore: missing Active Response script: $SCRIPT" >&2; exit 1; }

python3 - "$STATE_FILE" "$SCRIPT" "$ALLOWLIST" "$CONFIG" <<'PY'
import ipaddress
import json
import subprocess
import sys

state_file, script, allowlist_file, config_file = sys.argv[1:]

manager_ip = None
try:
    with open(config_file, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("NETWATCH_MANAGER_IP="):
                manager_ip = line.split("=", 1)[1].strip()
except (OSError, UnicodeDecodeError):
    pass

allow_entries = set()
allow_networks = []
try:
    with open(allowlist_file, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            line = line.split("#", 1)[0].strip()
            try:
                if "/" in line:
                    allow_networks.append(ipaddress.ip_network(line, strict=False))
                else:
                    allow_entries.add(str(ipaddress.ip_address(line)))
            except ValueError:
                print("NetWatch restore: invalid allowlist entry skipped", file=sys.stderr)
except (OSError, UnicodeDecodeError):
    print("NetWatch restore: allowlist unavailable; manager protection remains fail-safe", file=sys.stderr)

try:
    with open(state_file, encoding="utf-8") as f:
        state = json.load(f)
except Exception as err:
    print(f"NetWatch restore: cannot read state: {err}", file=sys.stderr)
    raise SystemExit(1)

if not isinstance(state, dict):
    print("NetWatch restore: state root is not an object", file=sys.stderr)
    raise SystemExit(1)

failures = 0
for ip_text, entry in state.items():
    if not isinstance(entry, dict):
        failures += 1
        continue

    if entry.get("block_type") != "permanent":
        continue

    if entry.get("expires_at"):
        continue

    try:
        ip_obj = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        failures += 1
        continue

    canonical = str(ip_obj)
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        continue

    if manager_ip:
        try:
            if ip_obj == ipaddress.ip_address(manager_ip):
                continue
        except ValueError:
            pass

    if canonical in allow_entries:
        continue

    if any(ip_obj.version == network.version and ip_obj in network for network in allow_networks):
        continue

    rule_id = str(entry.get("rule_id", "manual"))
    payload = {
        "command": "add",
        "parameters": {
            "alert": {
                "rule": {"id": rule_id},
                "data": {"srcip": canonical},
            }
        },
    }

    try:
        proc = subprocess.run(
            [script],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            print(
                f"NetWatch restore: failed to restore {canonical}: "
                f"{proc.stderr.strip() or 'exit ' + str(proc.returncode)}",
                file=sys.stderr,
            )
            failures += 1
    except Exception as err:
        print(f"NetWatch restore: failed to restore {canonical}: {err}", file=sys.stderr)
        failures += 1

raise SystemExit(1 if failures else 0)
PY
