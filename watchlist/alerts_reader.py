# Purpose: Reads and filters Wazuh alert records incrementally with offset and rotation tracking. Runs on: Linux Wazuh manager host with Python 3.
"""
Wazuh Alerts Reader Module (NetWatch Watchlist)
Implements incremental processing of Wazuh JSON alert streams in compliance with:
- FR-2.10: Reading brute-force and port-scan alerts from /var/ossec/logs/alerts/alerts.json.
- FR-2.11: Extracting offending source IPs, alert times, and attack reasons.
- SR-10: Ingestion hygiene and validation to prevent log-injection poison attacks.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, Generator, Optional, Tuple

logger = logging.getLogger("netwatch.watchlist.alerts")

TARGET_RULE_REASONS = {
    "100112": "brute_force",
    100112: "brute_force",
    "100121": "port_scan",
    100121: "port_scan",
}


def load_offset(offset_file_path: str) -> Tuple[int, int]:
    """Load previously saved file inode and byte offset.

    Returns:
        (inode, offset) tuple. Defaults to (0, 0) if file not found or corrupted.
    """
    if not os.path.isfile(offset_file_path):
        return (0, 0)

    try:
        with open(offset_file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            inode = int(data.get("inode", 0))
            offset = int(data.get("offset", 0))
            return (inode, offset)
    except (OSError, json.JSONDecodeError, ValueError) as err:
        logger.warning("Could not read offset file %s (%s); resetting to (0, 0)", offset_file_path, err)
        return (0, 0)


def save_offset(offset_file_path: str, inode: int, offset: int) -> None:
    """Atomically persist file inode and byte offset.

    Args:
        offset_file_path: Path to offset state file.
        inode: Current file inode number.
        offset: Byte offset processed up to.
    """
    os.makedirs(os.path.dirname(os.path.abspath(offset_file_path)), exist_ok=True)
    tmp_path = f"{offset_file_path}.tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump({"inode": inode, "offset": offset}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, offset_file_path)
    except OSError as err:
        logger.error("Failed to save offset to %s: %s", offset_file_path, err)


def extract_candidate_from_alert(alert_obj: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Inspect a decoded Wazuh alert and extract watchlist candidate if matching rule 100112 or 100121.

    Args:
        alert_obj: Decoded JSON alert object from alerts.json.

    Returns:
        Dict with keys {'srcip', 'reason', 'rule_id', 'timestamp'} or None if not an offending alert.
    """
    rule_data = alert_obj.get("rule", {})
    rule_id = str(rule_data.get("id", ""))
    if rule_id not in ("100112", "100121"):
        return None

    reason = TARGET_RULE_REASONS.get(rule_id, "unknown_attack")

    # Extract source IP from data.srcip or top-level srcip
    data_section = alert_obj.get("data", {})
    raw_srcip = None
    if isinstance(data_section, dict):
        raw_srcip = data_section.get("srcip") or data_section.get("src_ip")
    if not raw_srcip:
        raw_srcip = alert_obj.get("srcip")

    if not raw_srcip or not isinstance(raw_srcip, str):
        logger.debug("Offending alert rule %s missing srcip field", rule_id)
        return None

    timestamp = str(alert_obj.get("timestamp") or "")

    return {
        "srcip": raw_srcip.strip(),
        "reason": reason,
        "rule_id": rule_id,
        "timestamp": timestamp,
    }


def read_new_alerts(
    alerts_path: str,
    offset_file_path: Optional[str] = None,
) -> Generator[Dict[str, str], None, None]:
    """Incrementally read new alert records from alerts.json handling rotation and partial lines.

    Args:
        alerts_path: Path to /var/ossec/logs/alerts/alerts.json.
        offset_file_path: Optional path to persist file offset across runs.

    Yields:
        Candidate alert dicts for watchlisting.
    """
    if not os.path.isfile(alerts_path):
        logger.warning("Alerts file not found at %s", alerts_path)
        return

    try:
        file_stat = os.stat(alerts_path)
    except OSError as err:
        logger.error("Failed to stat alerts file %s: %s", alerts_path, err)
        return

    current_inode = file_stat.st_ino
    current_size = file_stat.st_size

    saved_inode, saved_offset = (0, 0)
    if offset_file_path:
        saved_inode, saved_offset = load_offset(offset_file_path)

    # Detect file rotation or truncation
    if saved_inode != current_inode or current_size < saved_offset:
        logger.info(
            "Log rotation detected for %s (saved inode=%d, curr inode=%d; saved offset=%d, curr size=%d). Rewinding to 0.",
            alerts_path,
            saved_inode,
            current_inode,
            saved_offset,
            current_size,
        )
        saved_offset = 0

    try:
        with open(alerts_path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(saved_offset)
            last_valid_pos = saved_offset

            while True:
                line = f.readline()
                if not line:
                    break

                # Ensure line is complete (ends with newline); do not advance offset over incomplete partial line
                if not line.endswith("\n") and f.tell() == current_size:
                    # Partial line written by Wazuh mid-write; rewind to start of partial line
                    f.seek(last_valid_pos)
                    break

                last_valid_pos = f.tell()
                clean_line = line.strip()
                if not clean_line:
                    continue

                try:
                    alert_json = json.loads(clean_line)
                    candidate = extract_candidate_from_alert(alert_json)
                    if candidate:
                        yield candidate
                except json.JSONDecodeError:
                    logger.debug("Skipped non-JSON line in alerts file")
                    continue

            # Persist updated offset
            if offset_file_path:
                save_offset(offset_file_path, current_inode, last_valid_pos)

    except OSError as err:
        logger.error("Error reading alerts file %s: %s", alerts_path, err)
