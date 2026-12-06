# Purpose: Unit tests for CTI hardening, current-year filtering, failure preservation, and diff metrics. Runs on: Developer workstation or CI running Pytest.
"""
NetWatch CTI Hardening Test Suite (Phase B)
Validates compliance with:
- FR-2.2: Current-calendar-year filter (drops earlier years, undated kept as current).
- FR-2.6: CDB compilation invocation via wazuh-makelists.
- FR-2.7 & 7.3: Feed failure handling: preserves existing list intact on network or parse failure.
- FR-2.8: Diff metrics logging (entries added, entries removed, total).
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cti.main import (
    compile_cdb_list,
    load_existing_cdb_ips,
    process_feed_text,
    run_pipeline,
)
from cti.validator import extract_year, is_entry_current_year

FIXTURES_DIR = Path(__file__).parent / "fixtures"


# ==============================================================================
# Current-Year Filter Tests (FR-2.2)
# ==============================================================================


def test_year_extraction_various_formats() -> None:
    """Test calendar year extraction from diverse feed timestamp formats."""
    assert extract_year("2026-04-10T08:30:00+00:00") == 2026
    assert extract_year("2026-02-14 09:12:00") == 2026
    assert extract_year("2025-11-03") == 2025
    assert extract_year("Date added: 2024/08/19") == 2024
    assert extract_year("no-date-here") is None


def test_is_entry_current_year_logic() -> None:
    """Verify FR-2.2 year filter rules."""
    ref_year = 2026

    # Current year matches
    assert is_entry_current_year("2026-01-01 00:00:00", reference_year=ref_year) is True
    assert is_entry_current_year("2026-12-31T23:59:59Z", reference_year=ref_year) is True

    # Earlier years must be dropped (FR-2.2)
    assert is_entry_current_year("2025-12-31 23:59:59", reference_year=ref_year) is False
    assert is_entry_current_year("2024-05-01", reference_year=ref_year) is False

    # Undated entries treated as current as of download time (FR-2.2)
    assert is_entry_current_year(None, reference_year=ref_year) is True
    assert is_entry_current_year("", reference_year=ref_year) is True
    assert is_entry_current_year("   ", reference_year=ref_year) is True
    assert is_entry_current_year("unknown_date", reference_year=ref_year) is True


def test_process_feed_text_filters_earlier_years() -> None:
    """Verify that records with past calendar years are excluded during feed processing."""
    feed_data = [
        {"ip_address": "198.51.100.10", "first_seen_utc": "2026-03-01 12:00:00"},
        {"ip_address": "198.51.100.11", "first_seen_utc": "2025-11-20 09:00:00"},  # Old year!
        {"ip_address": "198.51.100.12", "first_seen_utc": None},  # Undated -> keep!
    ]
    raw_json = json.dumps(feed_data)

    # Reference year 2026: 198.51.100.11 should be dropped
    ips_2026 = process_feed_text(
        raw_text=raw_json,
        parser_type="feodo_json",
        feed_name="feodo_test",
        allow_private=False,
        allowlist=set(),
        current_year_only=True,
        reference_year=2026,
    )
    assert "198.51.100.10" in ips_2026
    assert "198.51.100.12" in ips_2026
    assert "198.51.100.11" not in ips_2026

    # Reference year 2025: 198.51.100.10 should be dropped, 198.51.100.11 kept
    ips_2025 = process_feed_text(
        raw_text=raw_json,
        parser_type="feodo_json",
        feed_name="feodo_test",
        allow_private=False,
        allowlist=set(),
        current_year_only=True,
        reference_year=2025,
    )
    assert "198.51.100.11" in ips_2025
    assert "198.51.100.12" in ips_2025
    assert "198.51.100.10" not in ips_2025


# ==============================================================================
# Feed Failure Resilience Tests (FR-2.7, 7.3 - M3's Feed-Failure Test)
# ==============================================================================


def test_feed_failure_preserves_old_list(tmp_path: Path) -> None:
    """M3 Feed-Failure Test: Verify that a network or parse failure keeps the existing list intact."""
    output_target = tmp_path / "blacklisted-ips"
    initial_content = "198.51.100.50:\n198.51.100.51:\n"
    output_target.write_text(initial_content, encoding="utf-8")

    # Config with a live feed that fails (HTTP 500 or ConnectionError)
    config = {
        "output_path": str(output_target),
        "settings": {"allow_private_ips": False, "current_year_only": True},
        "feeds": [
            {
                "name": "failing_feed",
                "enabled": True,
                "url": "https://threats.invalid/feed.json",
                "parser": "feodo_json",
            }
        ],
    }

    # Simulate HTTP connection error
    with patch("cti.main.requests.get", side_effect=Exception("Connection refused")):
        exit_code = run_pipeline(config=config, dry_run=False)

    # Pipeline returns non-zero error because all feeds failed
    assert exit_code != 0

    # CRITICAL: Pre-existing file content must be exactly preserved!
    assert output_target.is_file()
    assert output_target.read_text(encoding="utf-8") == initial_content


def test_feed_parse_error_preserves_old_list(tmp_path: Path) -> None:
    """Verify that malformed corrupt JSON payload does not overwrite the old list."""
    output_target = tmp_path / "blacklisted-ips"
    initial_content = "198.51.100.99:\n"
    output_target.write_text(initial_content, encoding="utf-8")

    config = {
        "output_path": str(output_target),
        "settings": {},
        "feeds": [
            {
                "name": "corrupt_feed",
                "enabled": True,
                "url": "https://threats.invalid/bad.json",
                "parser": "feodo_json",
            }
        ],
    }

    # Mock successful HTTP but corrupted non-JSON content
    mock_resp = MagicMock()
    mock_resp.text = "<html><body>502 Bad Gateway</body></html>"
    mock_resp.raise_for_status.return_value = None

    with patch("cti.main.requests.get", return_value=mock_resp):
        exit_code = run_pipeline(config=config, dry_run=False)

    # Pipeline preserves existing list
    assert output_target.read_text(encoding="utf-8") == initial_content




def test_partial_feed_failure_merges_existing_indicators(tmp_path: Path) -> None:
    output_target = tmp_path / "blacklisted-ips"
    output_target.write_text("198.51.100.50:\n198.51.100.51:\n")
    config = {"output_path": str(output_target), "settings": {}, "feeds": [
        {"name": "healthy", "enabled": True, "url": "https://threats.invalid/healthy.json", "parser": "plaintext"},
        {"name": "failed", "enabled": True, "url": "https://threats.invalid/failed.json", "parser": "plaintext"},
    ]}
    def fake_get(url, **kwargs):
        response = MagicMock()
        response.raise_for_status.return_value = None
        response.text = "198.51.100.60\n" if "healthy" in url else None
        if "failed" in url:
            raise Exception("connection failed")
        return response
    with patch("cti.main.requests.get", side_effect=fake_get):
        exit_code = run_pipeline(config=config, reference_year=2026)
    assert exit_code == 0
    lines = set(output_target.read_text().splitlines())
    assert "198.51.100.50:" in lines
    assert "198.51.100.51:" in lines
    assert "198.51.100.60:" in lines

# ==============================================================================
# Diff Metrics and Compilation Tests (FR-2.6, FR-2.8)
# ==============================================================================


def test_load_existing_cdb_ips(tmp_path: Path) -> None:
    """Test parsing of pre-existing CDB list entries for diff calculation."""
    list_file = tmp_path / "blacklisted-ips"
    list_file.write_text(
        "# Pre-existing list\n198.51.100.1:\n198.51.100.2:\n\n",
        encoding="utf-8",
    )
    existing = load_existing_cdb_ips(str(list_file))
    assert existing == {"198.51.100.1", "198.51.100.2"}


def test_compile_cdb_list_missing_binary() -> None:
    """Verify compile_cdb_list handles missing wazuh-makelists gracefully in dev environments."""
    result = compile_cdb_list(makelists_path="/nonexistent/wazuh-makelists")
    assert result is False  # Missing binary is an explicit operational failure


def test_compile_cdb_list_execution() -> None:
    """Verify subprocess execution when wazuh-makelists is present."""
    with patch("os.path.exists", return_value=True):
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = "OK"
            mock_run.return_value.stderr = ""

            result = compile_cdb_list("/var/ossec/bin/wazuh-makelists")
            assert result is True
            mock_run.assert_called_once_with(
                ["/var/ossec/bin/wazuh-makelists"],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
