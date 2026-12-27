"""log-lens: read a web server access log and show what matters.

It reads Common and Combined Log Format lines, which is what Apache and
nginx write by default, and reports:

  * how many requests came in and from how many addresses
  * the busiest addresses and the most requested paths
  * the 404s, and which paths people are guessing at
  * addresses that look like scanners: lots of requests and lots of errors

Standard library only. Python 3.8 and up.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from typing import Dict, Iterable, List, Optional

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)


def parse_line(line: str) -> Optional[Dict[str, object]]:
    """Turn one log line into a dict, or None if the line is not a request."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    return {
        "ip": match.group("ip"),
        "time": match.group("time"),
        "method": match.group("method"),
        "path": match.group("path"),
        "status": int(match.group("status")),
    }


def parse_lines(lines: Iterable[str]) -> List[Dict[str, object]]:
    """Parse every line that looks like a request, skipping the rest."""
    entries = []
    for line in lines:
        entry = parse_line(line)
        if entry is not None:
            entries.append(entry)
    return entries


def summarize(entries: List[Dict[str, object]], top: int = 5) -> Dict[str, object]:
    """Count what the log holds: totals, top talkers, top paths, errors."""
    per_ip = Counter(entry["ip"] for entry in entries)
    per_path = Counter(entry["path"] for entry in entries)
    not_found = Counter(
        entry["path"] for entry in entries if entry["status"] == 404
    )
    errors = sum(1 for entry in entries if 400 <= entry["status"] <= 599)
    return {
        "requests": len(entries),
        "unique_ips": len(per_ip),
        "top_ips": per_ip.most_common(top),
        "top_paths": per_path.most_common(top),
        "not_found": sum(not_found.values()),
        "top_not_found": not_found.most_common(top),
        "error_requests": errors,
    }


def flag_scanners(
    entries: List[Dict[str, object]],
    min_requests: int = 20,
    min_error_ratio: float = 0.6,
) -> List[Dict[str, object]]:
    """Find addresses that behave like a scanner rather than a reader.

    An address is flagged when it made at least ``min_requests`` requests and
    at least ``min_error_ratio`` of them came back as an error, or when it
    asked for ten or more different paths that do not exist.
    """
    per_ip: Dict[str, List[Dict[str, object]]] = {}
    for entry in entries:
        per_ip.setdefault(entry["ip"], []).append(entry)

    flagged = []
    for ip, hits in per_ip.items():
        if len(hits) < min_requests:
            continue
        errors = sum(1 for hit in hits if 400 <= hit["status"] <= 599)
        missing_paths = {hit["path"] for hit in hits if hit["status"] == 404}
        error_ratio = errors / len(hits)
        if error_ratio >= min_error_ratio or len(missing_paths) >= 10:
            flagged.append(
                {
                    "ip": ip,
                    "requests": len(hits),
                    "errors": errors,
                    "error_ratio": round(error_ratio, 2),
                    "missing_paths": len(missing_paths),
                }
            )
    flagged.sort(key=lambda item: item["requests"], reverse=True)
    return flagged


def report(entries: List[Dict[str, object]], top: int = 5) -> Dict[str, object]:
    """Everything the CLI prints, as one dict."""
    summary = summarize(entries, top=top)
    summary["scanners"] = flag_scanners(entries)
    return summary


def print_report(data: Dict[str, object]) -> None:
    """Print the report for a person reading a terminal."""
    print("requests:      {0}".format(data["requests"]))
    print("unique IPs:    {0}".format(data["unique_ips"]))
    print("error replies: {0}".format(data["error_requests"]))
    print("404 replies:   {0}".format(data["not_found"]))

    print("\nbusiest addresses")
    for ip, count in data["top_ips"]:
        print("  {0:<20} {1}".format(ip, count))

    print("\nmost requested paths")
    for path, count in data["top_paths"]:
        print("  {0:<40} {1}".format(path, count))

    if data["top_not_found"]:
        print("\npaths that returned 404")
        for path, count in data["top_not_found"]:
            print("  {0:<40} {1}".format(path, count))

    if data["scanners"]:
        print("\naddresses that look like scanners")
        for item in data["scanners"]:
            print(
                "  {0:<20} {1} requests, {2} errors ({3}), {4} missing paths".format(
                    item["ip"],
                    item["requests"],
                    item["errors"],
                    item["error_ratio"],
                    item["missing_paths"],
                )
            )
    else:
        print("\nno scanner-like addresses found")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarise a web server access log."
    )
    parser.add_argument("logfile", help="path to the access log, or - for stdin")
    parser.add_argument(
        "--top", type=int, default=5, help="how many rows to show (default 5)"
    )
    parser.add_argument(
        "--json", action="store_true", help="print the report as JSON"
    )
    args = parser.parse_args(argv)

    if args.logfile == "-":
        entries = parse_lines(sys.stdin)
    else:
        try:
            with open(args.logfile, encoding="utf-8", errors="replace") as handle:
                entries = parse_lines(handle)
        except OSError as error:
            print("cannot read {0}: {1}".format(args.logfile, error), file=sys.stderr)
            return 1

    if not entries:
        print("no request lines found in {0}".format(args.logfile), file=sys.stderr)
        return 1

    data = report(entries, top=args.top)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print_report(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
