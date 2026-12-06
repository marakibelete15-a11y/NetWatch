# Purpose: Orchestrates CTI feed collection, normalization, validation, current-year filtering, and CDB list generation. Runs on: Linux manager or development machine with Python 3.
"""
CTI Orchestrator (NetWatch)
Main entry point for Cyber Threat Intelligence operations:
- Ingests feeds from Feodo Tracker and AbuseIPDB (FR-2.1)
- Validates IP addresses and filters non-routable/allowlisted ranges (FR-2.4, FR-4.9, SR-6)
- Current-year filter (FR-2.2): Drops indicators older than the current calendar year.
- Configurable private IP inclusion for isolated lab testing
- Feed failure handling: Preserves pre-existing CDB list on failure (FR-2.7, 7.3)
- Audit diff logging: Reports added, removed, and total entries per run (FR-2.8)
- Atomically writes output to Wazuh CDB source file (FR-2.5)
- Triggers Wazuh makelists CDB compilation (FR-2.6)
"""

from __future__ import annotations

import argparse
import logging
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set

import requests
import yaml

from cti.cdb_writer import write_cdb_list
from cti.parser import parse_feed_content
from cti.validator import is_entry_current_year, load_allowlist, validate_ip

# Setup base logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s) %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("netwatch.cti")


def load_config(config_path: str) -> Dict[str, Any]:
    """Load and parse CTI configuration file (YAML).

    Args:
        config_path: Path to YAML configuration file.

    Returns:
        Configuration dictionary.

    Raises:
        FileNotFoundError: If configuration file does not exist.
        yaml.YAMLError: If YAML syntax is invalid.
    """
    if not os.path.isfile(config_path):
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    if not isinstance(config, dict):
        raise ValueError(f"Invalid configuration format in {config_path}; root must be a mapping")

    return config


def load_existing_cdb_ips(list_path: str) -> Set[str]:
    """Load pre-existing IPs from a CDB source file to compute diff metrics (FR-2.8).

    Args:
        list_path: Path to the existing blacklisted-ips file.

    Returns:
        Set of IP strings currently present in the list.
    """
    existing: Set[str] = set()
    if not os.path.isfile(list_path):
        return existing

    try:
        with open(list_path, "r", encoding="utf-8") as f:
            for line in f:
                clean = line.strip()
                if not clean or clean.startswith("#"):
                    continue
                ip = clean.split(":", 1)[0].strip()
                if ip:
                    existing.add(ip)
    except OSError as err:
        logger.warning("Could not read pre-existing list from %s: %s", list_path, err)

    return existing


def compile_cdb_list(makelists_path: str = "/var/ossec/bin/wazuh-makelists") -> bool:
    """Compile Wazuh CDB lists using the official wazuh-makelists binary (FR-2.6).

    Executes via subprocess with list arguments to prevent shell injection (Rule 1, SR-9).

    Args:
        makelists_path: Path to the wazuh-makelists compiler binary.

    Returns:
        True if compilation succeeded or was skipped gracefully in non-Wazuh dev environment;
        False if execution failed with an error.
    """
    if not os.path.exists(makelists_path):
        logger.error("Wazuh makelists binary not found at '%s'; CDB compilation failed", makelists_path)
        return False

    logger.info("Compiling Wazuh CDB lists with: %s", makelists_path)
    try:
        result = subprocess.run(
            [makelists_path],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if result.returncode == 0:
            logger.info("Wazuh CDB compilation succeeded")
            return True
        else:
            logger.error(
                "Wazuh CDB compilation failed (exit code %d): %s",
                result.returncode,
                result.stderr.strip() or result.stdout.strip(),
            )
            return False
    except OSError as err:
        logger.error("Failed to execute '%s': %s", makelists_path, err)
        return False


def fetch_feed_http(
    feed_cfg: Dict[str, Any],
    timeout: int = 30,
) -> Optional[str]:
    """Fetch threat feed content over HTTPS.

    Args:
        feed_cfg: Dictionary with feed configuration (url, headers, auth_env, params).
        timeout: Request timeout in seconds.

    Returns:
        Raw response text if successful; None if request failed.
    """
    name = feed_cfg.get("name", "unnamed_feed")
    url = feed_cfg.get("url")
    if not url:
        logger.error("Feed '%s' missing 'url' directive", name)
        return None

    headers: Dict[str, str] = dict(feed_cfg.get("headers") or {})
    params: Dict[str, Any] = dict(feed_cfg.get("params") or {})

    auth_env = feed_cfg.get("auth_env")
    if auth_env:
        token = os.environ.get(auth_env)
        if not token:
            logger.warning(
                "Environment variable '%s' for feed '%s' is not set; skipping live feed",
                auth_env,
                name,
            )
            return None
        if "abuseipdb" in name.lower() or "abuse" in url.lower():
            headers["Key"] = token
        else:
            headers["Authorization"] = f"Bearer {token}"

    try:
        logger.info("Fetching threat feed '%s' from %s", name, url)
        response = requests.get(url, headers=headers, params=params, timeout=timeout)
        response.raise_for_status()
        return response.text
    except Exception as err:
        logger.error("Failed to fetch feed '%s' from %s: %s", name, url, err)
        return None


def process_feed_text(
    raw_text: str,
    parser_type: str,
    feed_name: str,
    allow_private: bool,
    allowlist: Set[Any],
    current_year_only: bool = True,
    reference_year: Optional[int] = None,
) -> Set[str]:
    """Parse raw feed content, apply validation and current-year filter.

    Args:
        raw_text: Content from HTTP response or input file.
        parser_type: Registered parser name.
        feed_name: Human-readable feed name.
        allow_private: Whether private RFC 1918 IPs are permitted (lab testing).
        allowlist: Set of allowlisted IPs/subnets to filter out.
        current_year_only: If True, enforce current-calendar-year filter (FR-2.2).
        reference_year: Injectable reference year for deterministic testing.

    Returns:
        Set of validated canonical IP addresses.
    """
    try:
        records = parse_feed_content(raw_text, parser_type, feed_name)
    except Exception as err:
        logger.error("Error parsing feed '%s' with parser '%s': %s", feed_name, parser_type, err)
        return set()

    validated_ips: Set[str] = set()
    malformed_count = 0
    expired_year_count = 0

    for rec in records:
        raw_ip = rec.get("ip")
        if not raw_ip:
            continue

        if current_year_only:
            date_val = rec.get("first_seen_or_last_reported")
            if not is_entry_current_year(date_val, reference_year=reference_year):
                expired_year_count += 1
                logger.debug(
                    "Dropped indicator %s: date '%s' is not in reference year %s",
                    raw_ip,
                    date_val,
                    reference_year,
                )
                continue

        cleaned_ip = validate_ip(raw_ip, allow_private=allow_private, allowlist=allowlist)
        if cleaned_ip:
            validated_ips.add(cleaned_ip)
        else:
            malformed_count += 1

    logger.info(
        "Feed '%s': %d records processed -> %d valid current IPs (dropped %d invalid/allowlisted, %d expired prior years)",
        feed_name,
        len(records),
        len(validated_ips),
        malformed_count,
        expired_year_count,
    )
    return validated_ips


def run_pipeline(
    config: Dict[str, Any],
    input_file: Optional[str] = None,
    parser_override: Optional[str] = None,
    output_override: Optional[str] = None,
    allow_private_override: Optional[bool] = None,
    allowlist_override: Optional[str] = None,
    current_year_only_override: Optional[bool] = None,
    reference_year: Optional[int] = None,
    compile_cdb_flag: bool = False,
    dry_run: bool = False,
) -> int:
    """Execute the end-to-end CTI ingestion, filtering, and list generation workflow.

    Args:
        config: Configuration dictionary.
        input_file: Optional path to an offline test file.
        parser_override: Optional parser type override for input file.
        output_override: Optional output path override.
        allow_private_override: Optional override for private IP filtering.
        allowlist_override: Optional override for allowlist path.
        current_year_only_override: Optional override for current-year filtering.
        reference_year: Injectable reference year for unit testing.
        compile_cdb_flag: If True, invoke Wazuh CDB compilation.
        dry_run: If True, do not modify files or execute system commands.

    Returns:
        0 on success, non-zero on failure.
    """
    settings = config.get("settings", {})
    output_path = output_override or config.get("output_path", "/var/ossec/etc/lists/blacklisted-ips")
    allowlist_path = allowlist_override or config.get("allowlist_path", "/var/ossec/etc/lists/allowlist")
    makelists_path = settings.get("wazuh_makelists_path", "/var/ossec/bin/wazuh-makelists")

    allow_private: bool
    if allow_private_override is not None:
        allow_private = allow_private_override
    else:
        allow_private = bool(settings.get("allow_private_ips", False))

    current_year_only: bool
    if current_year_only_override is not None:
        current_year_only = current_year_only_override
    else:
        current_year_only = bool(settings.get("current_year_only", True))

    logger.info(
        "NetWatch CTI Starting. Allow Private IPs: %s | Current-Year Only: %s | Output: %s",
        allow_private,
        current_year_only,
        output_path,
    )

    allowlist = load_allowlist(allowlist_path)
    existing_ips = load_existing_cdb_ips(output_path)

    all_validated_ips: Set[str] = set()
    successful_feeds = 0
    failed_feeds = 0

    if input_file:
        if not os.path.isfile(input_file):
            logger.error("Input file not found: %s", input_file)
            return 1

        parser_type = parser_override
        if not parser_type:
            lower_name = os.path.basename(input_file).lower()
            if "feodo" in lower_name:
                parser_type = "feodo_json"
            elif "abuse" in lower_name:
                parser_type = "abuseipdb_json"
            elif lower_name.endswith(".json"):
                parser_type = "feodo_json"
            else:
                parser_type = "plaintext"

        logger.info("Processing offline input file '%s' with parser '%s'", input_file, parser_type)
        try:
            with open(input_file, "r", encoding="utf-8") as f:
                content = f.read()
        except OSError as err:
            logger.error("Failed to read input file %s: %s", input_file, err)
            return 1

        ips = process_feed_text(
            raw_text=content,
            parser_type=parser_type,
            feed_name=os.path.basename(input_file),
            allow_private=allow_private,
            allowlist=allowlist,
            current_year_only=current_year_only,
            reference_year=reference_year,
        )
        all_validated_ips.update(ips)
        successful_feeds += 1

    else:
        feeds: List[Dict[str, Any]] = config.get("feeds", [])
        if not feeds:
            logger.warning("No feeds defined in configuration")

        timeout = int(settings.get("request_timeout", 30))
        for feed in feeds:
            if not feed.get("enabled", True):
                logger.debug("Feed '%s' is disabled; skipping", feed.get("name"))
                continue

            feed_name = feed.get("name", "unnamed_feed")
            parser_type = feed.get("parser", "plaintext")
            content = fetch_feed_http(feed, timeout=timeout)
            if content is None:
                logger.warning("Feed '%s' download failed; preserving pre-existing indicators (FR-2.7)", feed_name)
                failed_feeds += 1
                continue

            ips = process_feed_text(
                raw_text=content,
                parser_type=parser_type,
                feed_name=feed_name,
                allow_private=allow_private,
                allowlist=allowlist,
                current_year_only=current_year_only,
                reference_year=reference_year,
            )
            if ips:
                all_validated_ips.update(ips)
                successful_feeds += 1
            else:
                logger.warning("Feed '%s' yielded 0 valid indicators (failed parse or empty)", feed_name)
                failed_feeds += 1

    total_count = len(all_validated_ips)

    # FR-2.7 / 7.3: Preserve the old list on total failure.
    if successful_feeds == 0 and len(existing_ips) > 0 and not input_file:
        logger.error(
            "Feed update failed (successful=%d, failed=%d, valid_ips=%d). Preserving existing list of %d indicators at %s intact (FR-2.7, 7.3).",
            successful_feeds,
            failed_feeds,
            total_count,
            len(existing_ips),
            output_path,
        )
        return 1

    if failed_feeds > 0 and len(existing_ips) > 0 and not input_file:
        all_validated_ips.update(existing_ips)
        total_count = len(all_validated_ips)

    added_ips = all_validated_ips - existing_ips
    removed_ips = existing_ips - all_validated_ips
    logger.info(
        "Run metrics (FR-2.8): total_active=%d, entries_added=%d, entries_removed=%d",
        total_count,
        len(added_ips),
        len(removed_ips),
    )

    if dry_run:
        logger.info("[DRY RUN] Output would be written to %s (%d indicators)", output_path, total_count)
        sample = sorted(all_validated_ips)[:10]
        logger.info("[DRY RUN] First %d sample indicators: %s", len(sample), sample)
        return 0

    try:
        write_cdb_list(output_path, all_validated_ips)
    except Exception as err:
        logger.error("Failed to write CDB list to %s: %s. Old list remains intact.", output_path, err)
        return 1

    if compile_cdb_flag:
        if not compile_cdb_list(makelists_path):
            logger.error("CTI source list was written, but Wazuh CDB compilation failed")
            return 1

    logger.info("CTI pipeline completed successfully.")
    return 0


def build_cli_parser() -> argparse.ArgumentParser:
    """Construct command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="NetWatch CTI: Ingest, validate, filter, and write threat intelligence CDB lists."
    )
    parser.add_argument(
        "-c", "--config",
        dest="config_path",
        default=None,
        help="Path to YAML configuration file (defaults to cti/config.yaml or cti/config.example.yaml)",
    )
    parser.add_argument(
        "-i", "--input",
        dest="input_file",
        default=None,
        help="Path to offline sample feed file for offline testing",
    )
    parser.add_argument(
        "-p", "--parser",
        dest="parser_type",
        choices=["feodo_json", "abuseipdb_json", "plaintext"],
        default=None,
        help="Parser type to use with --input (auto-detected if omitted)",
    )
    parser.add_argument(
        "-o", "--output",
        dest="output_path",
        default=None,
        help="Destination path for blacklisted-ips CDB list file",
    )
    parser.add_argument(
        "-a", "--allowlist",
        dest="allowlist_path",
        default=None,
        help="Path to allowlist file",
    )
    parser.add_argument(
        "--allow-private",
        dest="allow_private",
        action="store_true",
        default=None,
        help="Permit private RFC 1918 IP addresses (required for local university lab simulation)",
    )
    parser.add_argument(
        "--no-year-filter",
        dest="no_year_filter",
        action="store_true",
        help="Disable current-calendar-year filter",
    )
    parser.add_argument(
        "--reference-year",
        dest="reference_year",
        type=int,
        default=None,
        help="Inject specific calendar year for current-year filtering (useful for unit testing)",
    )
    parser.add_argument(
        "--compile",
        dest="compile_cdb",
        action="store_true",
        help="Trigger wazuh-makelists compilation after writing output",
    )
    parser.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="Perform parsing and validation without writing files to disk",
    )
    parser.add_argument(
        "-v", "--verbose",
        dest="verbose",
        action="store_true",
        help="Enable verbose DEBUG logging",
    )
    return parser


def main() -> None:
    """CLI entry point."""
    parser = build_cli_parser()
    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)
        logging.getLogger("cti").setLevel(logging.DEBUG)

    config_path = args.config_path
    if not config_path:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        default_yaml = os.path.join(base_dir, "config.yaml")
        example_yaml = os.path.join(base_dir, "config.example.yaml")
        if os.path.isfile(default_yaml):
            config_path = default_yaml
        elif os.path.isfile(example_yaml):
            config_path = example_yaml
        else:
            config_path = "config.example.yaml"

    try:
        config = load_config(config_path)
    except Exception as err:
        if args.input_file:
            logger.warning("Config load failed (%s); using defaults for offline test", err)
            config = {"settings": {}, "feeds": []}
        else:
            logger.error("Could not load configuration from %s: %s", config_path, err)
            sys.exit(2)

    current_year_only = not args.no_year_filter if args.no_year_filter else None

    exit_code = run_pipeline(
        config=config,
        input_file=args.input_file,
        parser_override=args.parser_type,
        output_override=args.output_path,
        allow_private_override=args.allow_private,
        allowlist_override=args.allowlist_path,
        current_year_only_override=current_year_only,
        reference_year=args.reference_year,
        compile_cdb_flag=args.compile_cdb,
        dry_run=args.dry_run,
    )
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
