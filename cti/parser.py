# Purpose: Parsers for CTI threat feed formats (Feodo Tracker, AbuseIPDB, Plaintext). Runs on: Linux manager or development machine with Python 3.
"""
CTI Feed Parser Module (NetWatch)
Implements normalization of external threat intelligence feeds in compliance with:
- FR-2.1: Ingestion from open threat feeds (Feodo Tracker, AbuseIPDB).
- FR-2.2: Extraction of first-seen or last-reported date for current-year filtering.
- FR-2.4: Extraction of raw candidate IPs from structured feeds.
- FR-7.4: Config-driven parser extensibility for adding new feeds without rule changes.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

IndicatorRecord = Dict[str, Any]
ParserFunc = Callable[[str, str], List[IndicatorRecord]]


def parse_feodo_json(raw_text: str, source_name: str = "feodo_tracker") -> List[IndicatorRecord]:
    """Parse Feodo Tracker JSON blocklist feed.

    Args:
        raw_text: Raw JSON string from feed.
        source_name: Tag identifying the source.

    Returns:
        List of normalized indicator records.
    """
    records: List[IndicatorRecord] = []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as err:
        logger.error("Failed to decode JSON from %s feed: %s", source_name, err)
        return records

    items: List[Any]
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in ("data", "entries", "records", "ips"):
            if key in data and isinstance(data[key], list):
                items = data[key]
                break
        else:
            items = [data]
    else:
        logger.warning("Unexpected data type from %s: %s", source_name, type(data))
        return records

    for item in items:
        if not isinstance(item, dict):
            continue

        raw_ip = (
            item.get("ip_address")
            or item.get("ip")
            or item.get("dst_ip")
            or item.get("src_ip")
        )
        if not raw_ip or not isinstance(raw_ip, str):
            continue

        date_val = (
            item.get("first_seen_utc")
            or item.get("first_seen")
            or item.get("last_online")
            or item.get("date_added")
        )
        date_str = str(date_val).strip() if date_val is not None else None

        records.append({
            "ip": raw_ip.strip(),
            "first_seen_or_last_reported": date_str,
            "source": source_name,
        })

    logger.debug("Parsed %d raw records from %s", len(records), source_name)
    return records


def parse_abuseipdb_json(raw_text: str, source_name: str = "abuseipdb") -> List[IndicatorRecord]:
    """Parse AbuseIPDB Blacklist JSON endpoint response.

    Args:
        raw_text: Raw JSON string from AbuseIPDB API.
        source_name: Tag identifying the source.

    Returns:
        List of normalized indicator records.
    """
    records: List[IndicatorRecord] = []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as err:
        logger.error("Failed to decode JSON from %s feed: %s", source_name, err)
        return records

    if not isinstance(data, dict):
        logger.warning("AbuseIPDB response expected dict, got %s", type(data))
        return records

    data_list = data.get("data")
    if not isinstance(data_list, list):
        logger.warning("AbuseIPDB JSON has no 'data' list")
        return records

    for item in data_list:
        if not isinstance(item, dict):
            continue

        raw_ip = item.get("ipAddress") or item.get("ip")
        if not raw_ip or not isinstance(raw_ip, str):
            continue

        date_val = item.get("lastReportedAt") or item.get("reportedAt")
        date_str = str(date_val).strip() if date_val is not None else None

        records.append({
            "ip": raw_ip.strip(),
            "first_seen_or_last_reported": date_str,
            "source": source_name,
        })

    logger.debug("Parsed %d raw records from %s", len(records), source_name)
    return records


def parse_plaintext_ips(raw_text: str, source_name: str = "plaintext") -> List[IndicatorRecord]:
    """Parse generic newline-separated IP list or feed (one IP per line, '#' comments allowed).

    Args:
        raw_text: Text content of IP list.
        source_name: Tag identifying the source.

    Returns:
        List of normalized indicator records.
    """
    records: List[IndicatorRecord] = []
    for line in raw_text.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        if "#" in cleaned:
            cleaned = cleaned.split("#", 1)[0].strip()
        if not cleaned:
            continue

        records.append({
            "ip": cleaned,
            "first_seen_or_last_reported": None,
            "source": source_name,
        })

    logger.debug("Parsed %d lines from %s", len(records), source_name)
    return records


# Registry of supported feed parsers
PARSER_REGISTRY: Dict[str, ParserFunc] = {
    "feodo_json": parse_feodo_json,
    "abuseipdb_json": parse_abuseipdb_json,
    "plaintext": parse_plaintext_ips,
}


def register_parser(name: str, parser_func: ParserFunc) -> None:
    """Register a custom feed parser to support new threat intelligence sources.

    Args:
        name: Name identifier for the parser.
        parser_func: Callable accepting (raw_text, source_name) returning List[IndicatorRecord].
    """
    PARSER_REGISTRY[name] = parser_func
    logger.info("Registered custom CTI parser: %s", name)


def parse_feed_content(
    raw_text: str,
    parser_type: str,
    source_name: str,
) -> List[IndicatorRecord]:
    """Dispatch raw text to the appropriate parser by type name.

    Args:
        raw_text: Content received from feed URL or test file.
        parser_type: Name of parser in PARSER_REGISTRY.
        source_name: Label for the feed source.

    Returns:
        List of normalized indicator records.

    Raises:
        ValueError: If parser_type is not registered.
    """
    parser = PARSER_REGISTRY.get(parser_type)
    if not parser:
        raise ValueError(
            f"Unsupported parser type '{parser_type}'. Registered parsers: {list(PARSER_REGISTRY.keys())}"
        )
    return parser(raw_text, source_name)
