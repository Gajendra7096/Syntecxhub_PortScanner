#!/usr/bin/env python3

import argparse
import sys
from datetime import datetime

from logger_config import configure_logging, get_logger
from scanner import ScanError, ScanSummary, parse_ports, scan_host

logger = get_logger()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port_scanner.py",
        description="TCP port scanner",
        epilog="Only scan hosts you own or have permission to test.",
    )
    parser.add_argument("--host", required=True, help="Target hostname or IPv4 address.")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument(
        "--ports",
        help="Comma-separated ports and/or ranges, e.g. 22,80,443,8000-8010.",
    )
    selection.add_argument(
        "--range",
        dest="port_range",
        metavar="START-END",
        help="Inclusive port range, e.g. 1-1024.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        metavar="SEC",
        help="Per-connection timeout in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=50,
        metavar="N",
        help="Number of worker threads (default: 50).",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show extra debug diagnostics on the console.",
    )
    parser.add_argument(
        "-o", "--output",
        default="scan_results.log",
        metavar="FILE",
        help="Log file path (default: scan_results.log).",
    )
    return parser


def print_summary(summary: ScanSummary) -> None:
    open_ports = ", ".join(str(port) for port in summary.open_ports[:20])
    if len(summary.open_ports) > 20:
        open_ports += f", ... (+{len(summary.open_ports) - 20} more)"

    logger.info("SCAN SUMMARY - %s (%s)", summary.host, summary.ip)
    logger.info("Ports requested : %d", summary.total)
    logger.info("Ports scanned   : %d", summary.scanned)
    logger.info("OPEN            : %d  %s", len(summary.open_ports), open_ports)
    logger.info("CLOSED          : %d", summary.closed)
    logger.info("TIMEOUT         : %d", summary.timeouts)
    logger.info("ERROR           : %d", summary.errors)
    logger.info("Duration        : %.2f seconds", summary.duration)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    configure_logging(verbose=args.verbose, log_file=args.output)

    try:
        ports = parse_ports(args.ports, args.port_range)
    except ValueError as exc:
        parser.error(str(exc))
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.threads < 1:
        parser.error("--threads must be at least 1")

    logger.info(
        "Starting TCP scan of %s | %d port(s) | timeout=%.2fs | threads=%d",
        args.host,
        len(ports),
        args.timeout,
        args.threads,
    )
    logger.info("Started at %s", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    try:
        summary = scan_host(
            args.host,
            ports,
            timeout=args.timeout,
            max_workers=args.threads,
            verbose=args.verbose,
        )
    except (ScanError, ValueError) as exc:
        logger.error("Scan failed: %s", exc)
        return 2

    print_summary(summary)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(130)
