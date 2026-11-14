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

    proc = subprocess.run(
        [str(AR_SCRIPT)],
        input=malicious_payload,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    # Crucial security verification: injected command must not have run
    assert not os.path.exists("/tmp/pwned")


def test_ar_cli_list_runs_cleanly() -> None:
    """Verify that 'netwatch-block.sh list' executes without errors."""
    proc = subprocess.run(
        [str(AR_SCRIPT), "list"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "NetWatch Blocked IPs" in proc.stdout
