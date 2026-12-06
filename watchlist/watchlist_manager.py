# Purpose: Manages the NetWatch offender watchlist state, audit logging, and CDB list synchronizations. Runs on: Linux Wazuh manager host with Python 3.
"""
Watchlist Manager Module (NetWatch)
Maintains offender state and compiles Wazuh watchlist CDB lists in compliance with:
- FR-2.10 & FR-2.11: Extracting brute-force/port-scan offenders, deduplicating, recording reasons/timestamps.
- FR-2.12: Strict IP syntax validation, allowlist protection, and administrator removal capability.
- FR-4.10: Clear separation between watchlist removal and firewall block removal.
- SR-10: Ingestion validation to prevent allowlist pollution and log poisoning.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import os
from typing import Any, Dict, List, Optional, Set

from cti.cdb_writer import write_cdb_list
from cti.validator import load_allowlist, validate_ip

logger = logging.getLogger("netwatch.watchlist.manager")


class WatchlistManager:
    """Orchestrates persistent state, audit trails, and CDB synchronization for watchlisted offenders."""

    def __init__(
        self,
        state_file: str = "/var/lib/netwatch/watchlist.json",
        list_file: str = "/var/ossec/etc/lists/watchlist-ips",
        audit_log_file: str = "/var/log/netwatch/watchlist.log",
        allowlist_path: str = "/var/ossec/etc/lists/allowlist",
        allow_private: bool = False,
    ) -> None:
        self.state_file = state_file
        self.list_file = list_file
        self.audit_log_file = audit_log_file
        self.allowlist_path = allowlist_path
        self.allow_private = allow_private

        # Load allowlist (FR-2.12, FR-4.9, SR-10)
        self.allowlist = load_allowlist(allowlist_path)

        # In-memory representation of state: Dict[ip_str, entry_dict]
        self.entries: Dict[str, Dict[str, Any]] = {}
        self.load_state()

    def load_state(self) -> None:
        """Load state from persistent JSON file."""
        if not os.path.isfile(self.state_file):
            self.entries = {}
            return

        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    self.entries = data
                else:
                    logger.warning("Watchlist state file %s corrupted; resetting in-memory state", self.state_file)
                    self.entries = {}
        except (OSError, json.JSONDecodeError) as err:
            logger.error("Failed to load watchlist state from %s: %s", self.state_file, err)
            self.entries = {}

    def save_state(self) -> bool:
        """Atomically persist state to JSON file and report success."""
        os.makedirs(os.path.dirname(os.path.abspath(self.state_file)), exist_ok=True)
        tmp_path = f"{self.state_file}.tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self.entries, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.state_file)
            return True
        except OSError as err:
            logger.error("Failed to save watchlist state to %s: %s", self.state_file, err)
            return False

    def write_audit_log(self, action: str, ip: str, reason: str, details: str = "") -> None:
        """Append an entry to the human-readable audit log file (FR-2.11)."""
        now_utc = datetime.now(timezone.utc).isoformat()
        os.makedirs(os.path.dirname(os.path.abspath(self.audit_log_file)), exist_ok=True)
        log_line = f"{now_utc} ACTION={action} IP={ip} REASON={reason} DETAILS={details}\n"
        try:
            with open(self.audit_log_file, "a", encoding="utf-8") as f:
                f.write(log_line)
                f.flush()
        except OSError as err:
            logger.error("Failed to write to audit log %s: %s", self.audit_log_file, err)

    def add_offender(
        self,
        raw_ip: str,
        reason: str,
        rule_id: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> bool:
        """Validate and register an offending IP onto the watchlist.

        Guarantees:
        - Drops malformed strings or injection payloads (SR-10).
        - Skips allowlisted addresses (FR-2.12, SR-10).
        - Deduplication: Adds each IP once (FR-2.11); subsequent detections update last_seen and hit_count.

        Args:
            raw_ip: Candidate IP address string.
            reason: Attack classification ('brute_force', 'port_scan', or custom reason).
            rule_id: Triggering Wazuh rule ID (e.g. '100112' or '100121').
            timestamp: Alert timestamp from log.

        Returns:
            True if newly added or updated; False if rejected or allowlisted.
        """
        validated = validate_ip(raw_ip, allow_private=self.allow_private, allowlist=self.allowlist)
        if not validated:
            logger.info("Watchlist rejected candidate IP '%s' (invalid or allowlisted)", raw_ip)
            return False

        now_str = timestamp or datetime.now(timezone.utc).isoformat()

        if validated in self.entries:
            # Existing offender: update tracking metadata without duplicating entry in list
            entry = self.entries[validated]
            entry["last_seen"] = now_str
            entry["hit_count"] = entry.get("hit_count", 1) + 1
            if reason not in entry.get("reasons", []):
                entry.setdefault("reasons", [entry.get("reason", "unknown")]).append(reason)
            logger.info("Updated existing watchlist offender %s (total hits: %d)", validated, entry["hit_count"])
            self.write_audit_log("UPDATE", validated, reason, f"hit_count={entry['hit_count']} rule={rule_id}")
            if not self.save_state():
                return False
            return True

        # New offender
        self.entries[validated] = {
            "ip": validated,
            "reason": reason,
            "reasons": [reason],
            "rule_id": rule_id or "manual",
            "first_added": now_str,
            "last_seen": now_str,
            "hit_count": 1,
        }
        logger.info("Enrolled new offender on watchlist: %s (reason: %s)", validated, reason)
        self.write_audit_log("ADD", validated, reason, f"rule={rule_id or 'manual'}")
        if not self.save_state():
            return False
        return True

    def remove_offender(self, raw_ip: str, admin_user: str = "admin") -> bool:
        """Remove an IP address from the watchlist (FR-2.12).

        Note: As defined in SRS Section 3.6 & Contract, removing an IP from the watchlist
        is distinct from lifting an endpoint firewall block.

        Args:
            raw_ip: The IP address to remove.
            admin_user: Identifier of administrator performing removal.

        Returns:
            True if IP was found and removed; False if IP was not on the watchlist.
        """
        ip = raw_ip.strip()
        if ip not in self.entries:
            logger.warning("Attempted to remove non-existent watchlist IP: %s", ip)
            return False

        del self.entries[ip]
        if not self.save_state():
            self.load_state()
            return False
        self.write_audit_log("REMOVE", ip, "admin_action", f"user={admin_user}")
        logger.info("Removed %s from watchlist by %s", ip, admin_user)
        return True

    def list_offenders(self) -> List[Dict[str, Any]]:
        """Retrieve all currently active watchlist records sorted by first_added."""
        return sorted(self.entries.values(), key=lambda x: str(x.get("first_added", "")))

    def sync_cdb(self) -> int:
        """Atomically write the current watchlist entries to the Wazuh CDB list file.

        Returns:
            Number of IPs written to /var/ossec/etc/lists/watchlist-ips.
        """
        active_ips = list(self.entries.keys())
        written_count = write_cdb_list(self.list_file, active_ips)
        logger.info("Synchronized %d watchlist entries to %s", written_count, self.list_file)
        return written_count
