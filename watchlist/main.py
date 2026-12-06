# Purpose: CLI and scheduled orchestrator for NetWatch offender watchlist operations. Runs on: Linux Wazuh manager host with Python 3.
"""
Watchlist CLI & Service Orchestrator (NetWatch)
Main entry point for Watchlist operations:
- Tails alerts.json for rule IDs 100112 (brute force) and 100121 (port scan)
- Deduplicates and registers offenders into persistent state
- Atomically synchronizes /var/ossec/etc/lists/watchlist-ips (FR-2.11)
- Provides administrator CLI: list, add <ip> --reason, remove <ip> (FR-2.12)
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from typing import List

from cti.main import compile_cdb_list
from watchlist.alerts_reader import read_new_alerts
from watchlist.watchlist_manager import WatchlistManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s) %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("netwatch.watchlist")


def run_alerts_ingestion(
    manager: WatchlistManager,
    alerts_file: str,
    offset_file: str,
    compile_cdb: bool = False,
    makelists_path: str = "/var/ossec/bin/wazuh-makelists",
) -> int:
    """Read new alerts from alerts.json, update watchlist, and synchronize CDB list.

    Returns:
        Number of candidate alert detections processed.
    """
    logger.info("Starting alerts.json scan on %s (offset: %s)", alerts_file, offset_file)
    processed_count = 0
    state_changed = False

    for candidate in read_new_alerts(alerts_file, offset_file):
        processed_count += 1
        srcip = candidate["srcip"]
        reason = candidate["reason"]
        rule_id = candidate["rule_id"]
        timestamp = candidate["timestamp"]

        logger.info("Observed alert matching rule %s from %s (%s)", rule_id, srcip, reason)
        added = manager.add_offender(srcip, reason=reason, rule_id=rule_id, timestamp=timestamp)
        if added:
            state_changed = True

    if state_changed:
        written = manager.sync_cdb()
        if written != len(manager.entries):
            logger.error("Watchlist CDB synchronization wrote %d of %d entries", written, len(manager.entries))
            return 1
        if compile_cdb and not compile_cdb_list(makelists_path):
            logger.error("Watchlist CDB compilation failed")
            return 1
    else:
        logger.debug("No watchlist state changes detected during scan.")

    logger.info("Completed scan: processed %d offending alert events.", processed_count)
    return processed_count


def cmd_list(manager: WatchlistManager) -> None:
    """Print active watchlist in formatted table."""
    offenders = manager.list_offenders()
    if not offenders:
        print("Watchlist is currently empty.")
        return

    print(f"{'IP ADDRESS':<20} {'REASON':<15} {'HITS':<6} {'FIRST ADDED':<25} {'LAST SEEN':<25}")
    print("-" * 95)
    for entry in offenders:
        ip = entry.get("ip", "")
        reason = entry.get("reason", "")
        hits = entry.get("hit_count", 1)
        first_added = entry.get("first_added", "")[:19]
        last_seen = entry.get("last_seen", "")[:19]
        print(f"{ip:<20} {reason:<15} {hits:<6} {first_added:<25} {last_seen:<25}")
    print("-" * 95)
    print(f"Total watchlisted offenders: {len(offenders)}")


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        description="NetWatch Watchlist: Detect and maintain offender IPs for enhanced SIEM alerting."
    )
    # Global options
    parser.add_argument(
        "--alerts-file",
        default="/var/ossec/logs/alerts/alerts.json",
        help="Path to Wazuh alerts.json file",
    )
    parser.add_argument(
        "--offset-file",
        default="/var/lib/netwatch/alerts_offset.json",
        help="Path to persistent offset file",
    )
    parser.add_argument(
        "--state-file",
        default="/var/lib/netwatch/watchlist.json",
        help="Path to persistent watchlist JSON state file",
    )
    parser.add_argument(
        "--list-file",
        default="/var/ossec/etc/lists/watchlist-ips",
        help="Path to destination watchlist CDB source list file",
    )
    parser.add_argument(
        "--audit-log",
        default="/var/log/netwatch/watchlist.log",
        help="Path to watchlist audit log",
    )
    parser.add_argument(
        "--allowlist",
        default="/var/ossec/etc/lists/allowlist",
        help="Path to system allowlist",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Permit private RFC 1918 IPs (for lab simulation)",
    )
    parser.add_argument(
        "--compile",
        action="store_true",
        help="Trigger wazuh-makelists compilation when watchlist changes",
    )
    parser.add_argument(
        "--makelists-path",
        default="/var/ossec/bin/wazuh-makelists",
        help="Path to wazuh-makelists binary",
    )

    subparsers = parser.add_subparsers(dest="subcommand", help="Watchlist operation")

    # run subcommand (default for systemd service/timer)
    subparsers.add_parser("run", help="Incremental scan of alerts.json and update watchlist")

    # list subcommand
    subparsers.add_parser("list", help="List all currently watchlisted IP addresses")

    # add subcommand
    add_parser = subparsers.add_parser("add", help="Manually enroll an IP address onto the watchlist")
    add_parser.add_argument("ip", help="IP address to add")
    add_parser.add_argument("--reason", required=True, help="Reason for watchlisting (e.g. brute_force, port_scan)")

    # remove subcommand
    rem_parser = subparsers.add_parser("remove", help="Remove an IP address from the watchlist")
    rem_parser.add_argument("ip", help="IP address to remove")

    return parser


def main(argv: List[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    manager = WatchlistManager(
        state_file=args.state_file,
        list_file=args.list_file,
        audit_log_file=args.audit_log,
        allowlist_path=args.allowlist,
        allow_private=args.allow_private,
    )

    subcmd = args.subcommand or "run"

    if subcmd == "list":
        cmd_list(manager)
        return 0

    elif subcmd == "add":
        success = manager.add_offender(args.ip, reason=args.reason)
        if success:
            manager.sync_cdb()
            if args.compile:
                if not compile_cdb_list(args.makelists_path):
                    print("Failed to compile watchlist CDB list.")
                    return 1
            print(f"Successfully added {args.ip} to watchlist.")
            return 0
        else:
            print(f"Failed to add {args.ip} (invalid IP syntax or address is allowlisted).")
            return 1

    elif subcmd == "remove":
        success = manager.remove_offender(args.ip)
        if success:
            manager.sync_cdb()
            if args.compile:
                if not compile_cdb_list(args.makelists_path):
                    print("Failed to compile watchlist CDB list.")
                    return 1
            print(f"Successfully removed {args.ip} from watchlist.")
            return 0
        else:
            print(f"IP {args.ip} not found on watchlist.")
            return 1

    elif subcmd == "run":
        run_alerts_ingestion(
            manager=manager,
            alerts_file=args.alerts_file,
            offset_file=args.offset_file,
            compile_cdb=args.compile,
            makelists_path=args.makelists_path,
        )
        return 0

    else:
        parser.print_help()
        return 2


if __name__ == "__main__":
    sys.exit(main())
