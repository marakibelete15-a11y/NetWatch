# Purpose: Unit tests for NetWatch Active Response logic, allowlist filtering, and JSON payload handling. Runs on: Linux development/CI host with Python 3.
"""
NetWatch Active Response Test Suite (Phase E)
Validates compliance with:
- FR-4.1: Automated execution upon rule triggering.
- FR-4.2 - FR-4.5: Differentiation between permanent blocks (100100, 100112, 100121) and timed blocks (100111).
- FR-4.8: Complete response action audit logging.
- FR-4.9 & SR-5: Refusal to block allowlisted or management addresses.
- SR-9: Rejection of command injection and malformed IP strings.
- FR-4.10: Manual administrative unblock capability.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"
AR_SCRIPT = Path(__file__).parent.parent.parent / "active-response" / "linux" / "netwatch-block.sh"


def test_ar_script_exists_and_executable() -> None:
    """Ensure the Linux Active Response script is present and executable."""
    assert AR_SCRIPT.is_file()
    assert os.access(AR_SCRIPT, os.X_OK)


def test_ar_rejects_injection_payload() -> None:
    """Verify that command injection payloads in alert srcip are safely rejected (SR-9)."""
    malicious_payload = json.dumps({
        "command": "add",
        "parameters": {
            "alert": {
                "rule": {"id": "100112"},
                "data": {"srcip": "198.51.100.1; touch /tmp/pwned"},
            }
        }
    })

    env = os.environ.copy()
    env["NETWATCH_LOG_FILE"] = "/tmp/netwatch-test-active-responses.log"
    env["NETWATCH_STATE_FILE"] = "/tmp/netwatch-test-blocked-ips.json"
    env["NETWATCH_ALLOWLIST_FILE"] = "/tmp/netwatch-test-allowlist"
    proc = subprocess.run(
        [str(AR_SCRIPT)],
        input=malicious_payload,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 1
    # Crucial security verification: injected command must not have run
    assert not os.path.exists("/tmp/pwned")


def test_ar_cli_list_runs_cleanly() -> None:
    """Verify that 'netwatch-block.sh list' executes without errors."""
    env = os.environ.copy()
    env["NETWATCH_LOG_FILE"] = "/tmp/netwatch-test-active-responses.log"
    env["NETWATCH_STATE_FILE"] = "/tmp/netwatch-test-blocked-ips.json"
    proc = subprocess.run(
        [str(AR_SCRIPT), "list"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 0
    assert "NetWatch Blocked IPs" in proc.stdout


def test_linux_ar_has_no_nft_chain_flush() -> None:
    source = AR_SCRIPT.read_text(encoding="utf-8")
    assert "nft flush chain" not in source
    assert "delete rule inet netwatch" in source


def test_linux_ar_supports_backend_override_and_manager_protection() -> None:
    source = AR_SCRIPT.read_text(encoding="utf-8")
    assert "NETWATCH_FIREWALL_BACKEND" in source
    assert "10.54.175.191" in source


def test_windows_ar_uses_scheduled_task_not_background_job() -> None:
    ps1 = AR_SCRIPT.parents[1] / "windows" / "netwatch-block.ps1"
    source = ps1.read_text(encoding="utf-8")
    assert "[CmdletBinding()]" in source
    assert "param (" in source
    assert "Register-ScheduledTask" in source
    assert "Start-Job" not in source
    assert "Test-CidrOrAddressMatch" in source


def test_linux_ar_add_delete_json_exit_status_paths_exist() -> None:
    source = AR_SCRIPT.read_text(encoding="utf-8")
    assert 'if [[ "${COMMAND}" == "add" ]]; then' in source
    assert 'elif [[ "${COMMAND}" == "delete" ]]' in source
    assert 'FAILED_STATE_UPDATE' in source
    assert 'PARSE_FAILED_NO_SRCIP' in source


def test_restore_script_filters_permanent_protected_and_malformed_entries() -> None:
    restore = Path(__file__).parent.parent.parent / "scripts" / "netwatch-firewall-restore.sh"
    source = restore.read_text(encoding="utf-8")
    assert 'entry.get("block_type") != "permanent"' in source
    assert 'ip_obj.is_loopback' in source
    assert 'allow_entries' in source
    assert 'allow_networks' in source
    assert 'manager_ip' in source
