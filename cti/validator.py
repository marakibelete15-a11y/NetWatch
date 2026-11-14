# Purpose: Validates CTI indicator syntax, network scope, allowlist exclusion, and calendar-year freshness. Runs on: Linux manager or development machine with Python 3.
"""
CTI Validator Module (NetWatch)
Implements indicator hygiene and IP validation in compliance with:
- FR-2.2: Current-calendar-year filter and timestamp extraction.
- FR-2.4: Extraction of valid IP addresses; dropping malformed entries, comments, duplicates.
- FR-2.12: Strict validation and allowlist exclusion.
- FR-4.9 / SR-5: Prevention of self-inflicted denial of service by honoring allowlist.
- SR-6: Strict rejection of malformed or hostile feed entries.
- SR-9: Guaranteeing that only verified IP addresses reach lists and response scripts.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import logging
import os
import re
from typing import Optional, Set, Union

logger = logging.getLogger(__name__)

NetworkOrAddress = Union[
    ipaddress.IPv4Address,
    ipaddress.IPv6Address,
    ipaddress.IPv4Network,
    ipaddress.IPv6Network,
]

RFC_1918_ULA_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def is_rfc1918_or_ula(ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Check if an IP address belongs to RFC 1918 or RFC 4193 (ULA) private address space."""
    return any(ip_obj in net for net in RFC_1918_ULA_NETWORKS)


def load_allowlist(allowlist_path: Optional[str]) -> Set[NetworkOrAddress]:
    """Load and parse allowlisted IP addresses and CIDR ranges from a file.

    Format: One IPv4/IPv6 address or CIDR network per line. Lines starting with
    '#' and blank lines are ignored.

    Args:
        allowlist_path: Path to the allowlist file.

    Returns:
        Set of validated ipaddress Address or Network objects.
    """
    allowed: Set[NetworkOrAddress] = set()
    if not allowlist_path:
        return allowed

    if not os.path.isfile(allowlist_path):
        logger.warning("Allowlist file not found at %s. Proceeding with empty allowlist.", allowlist_path)
        return allowed

    try:
        with open(allowlist_path, "r", encoding="utf-8") as f:
            for line_no, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                if "#" in line:
                    line = line.split("#", 1)[0].strip()

                try:
                    if "/" in line:
                        net = ipaddress.ip_network(line, strict=False)
                        allowed.add(net)
                    else:
                        addr = ipaddress.ip_address(line)
                        allowed.add(addr)
                except ValueError as ve:
                    logger.warning(
                        "Ignoring invalid entry in allowlist at %s:%d: %s (%s)",
                        allowlist_path,
                        line_no,
                        line,
                        ve,
                    )
    except OSError as err:
        logger.error("Failed to read allowlist from %s: %s", allowlist_path, err)

    logger.debug("Loaded %d allowlist entries from %s", len(allowed), allowlist_path)
    return allowed


def is_ip_allowlisted(
    ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
    allowlist: Set[NetworkOrAddress],
) -> bool:
    """Check if an IP address is contained in the allowlist.

    Args:
        ip_obj: An ipaddress IPv4Address or IPv6Address object.
        allowlist: Set of allowed addresses and CIDR networks.

    Returns:
        True if the IP matches an entry or subnet in the allowlist; False otherwise.
    """
    for entry in allowlist:
        if isinstance(entry, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if ip_obj in entry:
                return True
        elif ip_obj == entry:
            return True
    return False


def validate_ip(
    raw_ip: str,
    allow_private: bool = False,
    allowlist: Optional[Set[NetworkOrAddress]] = None,
) -> Optional[str]:
    """Validate, sanitize, and filter a raw IP address string.

    Rules applied:
    1. Strips whitespace and verifies RFC 791/2460 syntax via `ipaddress`.
    2. Drops loopback, multicast, unspecified, link-local, and reserved ranges.
    3. Drops private RFC 1918 / RFC 4193 addresses unless `allow_private` is True
       (configurable for university lab simulation scenarios).
    4. Drops any address matching the configured allowlist (FR-4.9, SR-5).

    Args:
        raw_ip: The candidate IP string from feed or alert.
        allow_private: If True, allows private network addresses (e.g. lab VM subnet).
        allowlist: Optional set of allowed addresses/networks to skip.

    Returns:
        Canonical string representation of the IP if valid and permitted; None otherwise.
    """
    if not isinstance(raw_ip, str):
        return None

    candidate = raw_ip.strip()
    if not candidate or candidate.startswith("#"):
        return None

    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        logger.debug("Dropped malformed IP address: %s", candidate)
        return None

    # Filter non-routable / special scopes
    if ip_obj.is_loopback:
        logger.debug("Dropped loopback IP: %s", ip_obj)
        return None
    if ip_obj.is_multicast:
        logger.debug("Dropped multicast IP: %s", ip_obj)
        return None
    if ip_obj.is_unspecified:
        logger.debug("Dropped unspecified IP: %s", ip_obj)
        return None
    if ip_obj.is_reserved:
        logger.debug("Dropped reserved IP: %s", ip_obj)
        return None
    if ip_obj.is_link_local:
        logger.debug("Dropped link-local IP: %s", ip_obj)
        return None

    # Filter private RFC 1918/4193 unless explicitly allowed for lab testing
    if is_rfc1918_or_ula(ip_obj) and not allow_private:
        logger.debug("Dropped private IP (allow_private is False): %s", ip_obj)
        return None

    # Check allowlist
    if allowlist and is_ip_allowlisted(ip_obj, allowlist):
        logger.debug("Dropped allowlisted IP: %s", ip_obj)
        return None

    return str(ip_obj)


def extract_year(date_str: str) -> Optional[int]:
    """Extract 4-digit calendar year from date string formats.

    Matches common feed timestamp formats (ISO 8601, RFC 3339, standard YYYY-MM-DD).
    """
    match = re.search(r"\b(19\d\d|20\d\d)\b", date_str)
    if match:
        return int(match.group(1))
    return None


def is_entry_current_year(
    date_str: Optional[str],
    reference_year: Optional[int] = None,
) -> bool:
    """Check if indicator date belongs to the current calendar year (FR-2.2).

    Rules:
    - If date_str is None, empty, or unparseable, it is treated as current as of download time.
    - If date_str contains a valid year, it must equal reference_year (defaults to current UTC year).

    Args:
        date_str: First-seen or last-reported date string from the feed record.
        reference_year: Injectable reference year for deterministic unit testing.

    Returns:
        True if the entry is within the current year or undated; False if older.
    """
    if not date_str or not date_str.strip():
        return True

    ref_year = reference_year if reference_year is not None else datetime.now(timezone.utc).year
    year = extract_year(date_str)
    if year is None:
        return True
    return year == ref_year
