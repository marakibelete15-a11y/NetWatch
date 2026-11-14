# Purpose: Safely writes validated indicators to Wazuh CDB source list files atomically. Runs on: Linux Wazuh manager or development machine.
"""
CTI CDB Writer Module (NetWatch)
Implements atomic writing of Wazuh Constant Database (CDB) list files in compliance with:
- FR-2.5: Writing key-value pairs (IP:) to destination list path.
- FR-2.7 & 7.3: Atomic file replacement; previous list is preserved on failure.
- Rule 2: fsync + os.replace within the same directory filesystem.
"""

from __future__ import annotations

import logging
import os
import tempfile
from typing import Iterable, Set

logger = logging.getLogger(__name__)


def write_cdb_list(target_path: str, ip_list: Iterable[str]) -> int:
    """Write validated IP addresses atomically to a Wazuh CDB source list file.

    Each address is written in the form:
        <IP>:

    Atomic guarantees:
    - Writes to a temporary file in the same directory as target_path.
    - Flushes Python buffer and executes os.fsync on underlying file descriptor.
    - Atomically replaces target_path with temp file via os.replace.
    - Leaves any pre-existing target file unchanged if an error occurs.

    Args:
        target_path: Absolute or relative path to the destination CDB list file.
        ip_list: Iterable of valid, sanitized IP address strings.

    Returns:
        Number of unique IP addresses successfully written.

    Raises:
        OSError: If directory creation, file write, fsync, or rename fails.
    """
    abs_target = os.path.abspath(target_path)
    target_dir = os.path.dirname(abs_target)

    os.makedirs(target_dir, exist_ok=True)

    unique_ips: Set[str] = set()
    for ip in ip_list:
        clean_ip = ip.strip()
        if clean_ip:
            unique_ips.add(clean_ip)

    sorted_ips = sorted(unique_ips)

    temp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            dir=target_dir,
            prefix=".cdb_tmp_",
            suffix=".tmp",
            delete=False,
            encoding="utf-8",
        ) as tmp_file:
            temp_path = tmp_file.name

            for ip in sorted_ips:
                tmp_file.write(f"{ip}:\n")

            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        try:
            os.chmod(temp_path, 0o660)
        except OSError:
            pass

        os.replace(temp_path, abs_target)
        temp_path = None

        logger.info(
            "Atomically wrote %d indicators to %s",
            len(sorted_ips),
            abs_target,
        )
        return len(sorted_ips)

    except Exception as err:
        logger.error("Failed to write CDB list to %s: %s", abs_target, err)
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
        raise
