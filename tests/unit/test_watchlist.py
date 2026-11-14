# Purpose: Unit tests for NetWatch watchlist manager, alerts reader, and admin CLI. Runs on: Developer workstation or CI running Pytest.
"""
NetWatch Watchlist Test Suite (Phase C)
Validates compliance with:
- FR-2.10: Reading brute-force (100112) and port-scan (100121) alerts from alerts.json.
- FR-2.11: Deduplicating offenders, tracking reason, first/last timestamps, atomic CDB sync.
- FR-2.12 & SR-10: Strict IP validation, rejection of hostile payloads, allowlist skipping.
- FR-4.10: Admin removal of watchlist entries.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from watchlist.alerts_reader import (
    extract_candidate_from_alert,
    load_offset,
    read_new_alerts,
    save_offset,
)
from watchlist.main import main as watchlist_cli_main
from watchlist.watchlist_manager import WatchlistManager

FIXTURES_DIR = Path(__file__).parent / "fixtures"


# ==============================================================================
# Alerts Reader Tests (FR-2.10)
# ==============================================================================


def test_extract_candidate_rules() -> None:
    """Verify rule 100112 and 100121 extraction, and rejection of other rules."""
    # Rule 100112 (Brute force)
    alert_bf = {
        "timestamp": "2026-11-14T08:00:00Z",
        "rule": {"id": 100112, "description": "SSH Brute Force"},
        "data": {"srcip": "198.51.100.55"},
    }
    cand_bf = extract_candidate_from_alert(alert_bf)
    assert cand_bf is not None
    assert cand_bf["srcip"] == "198.51.100.55"
    assert cand_bf["reason"] == "brute_force"

    # Rule 100121 (Port scan)
    alert_scan = {
        "timestamp": "2026-11-14T08:05:00Z",
        "rule": {"id": "100121", "description": "Port scan detected"},
        "data": {"srcip": "198.51.100.66"},
    }
    cand_scan = extract_candidate_from_alert(alert_scan)
    assert cand_scan is not None
    assert cand_scan["srcip"] == "198.51.100.66"
    assert cand_scan["reason"] == "port_scan"

    # Irrelevant rule (e.g. standard rule 5710)
    alert_other = {
        "timestamp": "2026-11-14T08:10:00Z",
        "rule": {"id": 5710},
        "data": {"srcip": "198.51.100.77"},
    }
    assert extract_candidate_from_alert(alert_other) is None


def test_read_new_alerts_incremental(tmp_path: Path) -> None:
    """Verify incremental tailing of alerts.json with offset tracking and partial lines."""
    alerts_file = tmp_path / "alerts.json"
    offset_file = tmp_path / "alerts_offset.json"

    line1 = json.dumps({
        "timestamp": "2026-11-14T08:00:00Z",
        "rule": {"id": "100112"},
        "data": {"srcip": "198.51.100.1"},
    }) + "\n"

    line2 = json.dumps({
        "timestamp": "2026-11-14T08:01:00Z",
        "rule": {"id": "100121"},
        "data": {"srcip": "198.51.100.2"},
    }) + "\n"

    # First write: line1 only
    alerts_file.write_text(line1, encoding="utf-8")

    cands_first = list(read_new_alerts(str(alerts_file), str(offset_file)))
    assert len(cands_first) == 1
    assert cands_first[0]["srcip"] == "198.51.100.1"

    # Second read without new data -> yields nothing
    cands_second = list(read_new_alerts(str(alerts_file), str(offset_file)))
    assert len(cands_second) == 0

    # Append line2 and a partial uncommitted line
    with open(alerts_file, "a", encoding="utf-8") as f:
        f.write(line2)
        f.write('{"timestamp": "incomplet')  # partial line, should not be consumed!

    cands_third = list(read_new_alerts(str(alerts_file), str(offset_file)))
    assert len(cands_third) == 1
    assert cands_third[0]["srcip"] == "198.51.100.2"


# ==============================================================================
# Watchlist Manager Tests (FR-2.11, FR-2.12, SR-10)
# ==============================================================================


def test_watchlist_deduplication_and_state(tmp_path: Path) -> None:
    """Verify that an offender IP is added once, hit count increments, and CDB list has no duplicates."""
    state_file = tmp_path / "watchlist.json"
    list_file = tmp_path / "watchlist-ips"
    audit_file = tmp_path / "watchlist.log"
    allowlist_file = FIXTURES_DIR / "sample_allowlist.txt"

    mgr = WatchlistManager(
        state_file=str(state_file),
        list_file=str(list_file),
        audit_log_file=str(audit_file),
        allowlist_path=str(allowlist_file),
        allow_private=False,
    )

    # First addition
    res1 = mgr.add_offender("198.51.100.90", reason="brute_force", rule_id="100112")
    assert res1 is True
    assert len(mgr.list_offenders()) == 1
    assert mgr.entries["198.51.100.90"]["hit_count"] == 1

    # Second addition of the SAME IP
    res2 = mgr.add_offender("198.51.100.90", reason="port_scan", rule_id="100121")
    assert res2 is True
    assert len(mgr.list_offenders()) == 1  # Still 1 unique entry
    assert mgr.entries["198.51.100.90"]["hit_count"] == 2
    assert "port_scan" in mgr.entries["198.51.100.90"]["reasons"]

    # Sync CDB list
    count = mgr.sync_cdb()
    assert count == 1
    assert list_file.read_text(encoding="utf-8").splitlines() == ["198.51.100.90:"]


def test_watchlist_allowlist_and_hostile_rejection(tmp_path: Path) -> None:
    """Ensure allowlisted addresses and command injection payloads are rejected (FR-2.12, SR-10)."""
    state_file = tmp_path / "watchlist.json"
    list_file = tmp_path / "watchlist-ips"
    audit_file = tmp_path / "watchlist.log"
    allowlist_file = FIXTURES_DIR / "sample_allowlist.txt"

    mgr = WatchlistManager(
        state_file=str(state_file),
        list_file=str(list_file),
        audit_log_file=str(audit_file),
        allowlist_path=str(allowlist_file),
        allow_private=False,
    )

    # Allowlisted IP (192.0.2.1 in fixture) must be rejected
    assert mgr.add_offender("192.0.2.1", reason="brute_force") is False
    assert "192.0.2.1" not in mgr.entries

    # Command injection attempt must be rejected
    assert mgr.add_offender("198.51.100.1; rm -rf /", reason="exploit") is False
    assert mgr.add_offender("$(reboot)", reason="exploit") is False
    assert mgr.add_offender("not-an-ip", reason="bad") is False


def test_watchlist_admin_cli_flow(tmp_path: Path) -> None:
    """Verify administrator CLI: add, list, and remove commands (FR-2.12)."""
    state_file = tmp_path / "watchlist.json"
    list_file = tmp_path / "watchlist-ips"
    audit_file = tmp_path / "watchlist.log"

    args_base = [
        "--state-file", str(state_file),
        "--list-file", str(list_file),
        "--audit-log", str(audit_file),
        "--allowlist", "/nonexistent/allowlist",
    ]

    # 1. Add IP via CLI
    ret_add = watchlist_cli_main(args_base + ["add", "198.51.100.88", "--reason", "manual_test"])
    assert ret_add == 0
    assert list_file.is_file()
    assert "198.51.100.88:" in list_file.read_text(encoding="utf-8")

    # 2. List IPs via CLI
    ret_list = watchlist_cli_main(args_base + ["list"])
    assert ret_list == 0

    # 3. Remove IP via CLI
    ret_rem = watchlist_cli_main(args_base + ["remove", "198.51.100.88"])
    assert ret_rem == 0
    assert "198.51.100.88:" not in list_file.read_text(encoding="utf-8")
    assert list_file.read_text(encoding="utf-8").strip() == ""
