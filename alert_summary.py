#!/usr/bin/env python3
"""
alert_summary.py

Simple Suricata EVE JSON alert summarizer with colored terminal output.
Reads /var/log/suricata/eve.json by default and prints top talkers and signatures.
"""

import json
from collections import Counter
from pathlib import Path
import argparse


# ANSI color codes for pretty output
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"


def color(text: str, *styles: str) -> str:
    """Wrap text in ANSI color/style codes."""
    if not styles:
        return str(text)
    return "".join(styles) + str(text) + RESET


def parse_args():
    parser = argparse.ArgumentParser(
        description="Summarize Suricata alerts from eve.json (with colored output)"
    )
    parser.add_argument(
        "-f",
        "--file",
        default="/var/log/suricata/eve.json",
        help="Path to eve.json (default: /var/log/suricata/eve.json)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="How many top items to show in each section (default: 10)",
    )
    return parser.parse_args()


def severity_color(count: int) -> str:
    """Rough visual scale for total alert count."""
    if count == 0:
        return DIM
    if count < 100:
        return GREEN
    if count < 1000:
        return YELLOW
    return RED


def main():
    args = parse_args()
    eve_path = Path(args.file)

    if not eve_path.exists():
        print(color(f"[!] EVE file not found: {eve_path}", RED, BOLD))
        return 1

    sig_counter = Counter()
    src_counter = Counter()
    dest_counter = Counter()
    flow_counter = Counter()  # (src_ip, dest_ip, dest_port) -> count

    total_alerts = 0

    print(color(f"[*] Reading EVE file: {eve_path}", CYAN))

    # Read the file line by line so it works even if eve.json is large.
    with eve_path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                # Skip bad JSON lines (e.g., during rotation)
                continue

            if event.get("event_type") != "alert":
                continue

            total_alerts += 1

            alert = event.get("alert", {})
            signature = alert.get("signature", "UNKNOWN_SIGNATURE")

            src_ip = event.get("src_ip", "UNKNOWN_SRC")
            dest_ip = event.get("dest_ip", "UNKNOWN_DST")
            dest_port = event.get("dest_port", "UNKNOWN_PORT")

            sig_counter[signature] += 1
            src_counter[src_ip] += 1
            dest_counter[dest_ip] += 1
            flow_counter[(src_ip, dest_ip, dest_port)] += 1

    print()
    print(color("=================================", BOLD, CYAN))
    print(color(" Suricata Alert Summary Report ", BOLD, CYAN))
    print(color("=================================", BOLD, CYAN))

    sev_style = severity_color(total_alerts)
    print(f"Total alerts found: {color(total_alerts, sev_style, BOLD)}")

    if total_alerts == 0:
        print()
        print(color("No alerts found in this file.", YELLOW))
        return 0

    def print_counter(title, counter, formatter=str):
        print()
        print(color(title, BOLD, MAGENTA))
        print(color("-" * len(title), MAGENTA))
        for item, count in counter.most_common(args.top):
            count_str = color(f"{count:6}", CYAN)
            print(f"{count_str}  {formatter(item)}")

    # Top signatures by count
    print_counter("Top Signatures", sig_counter)

    # Top source IPs
    print_counter("Top Source IPs", src_counter)

    # Top destination IPs
    print_counter("Top Destination IPs", dest_counter)

    # Top flows (src -> dst:port)
    def format_flow(key):
        src_ip, dest_ip, dest_port = key
        return f"{src_ip}  ->  {dest_ip}:{dest_port}"

    print_counter("Top Flows (src_ip -> dest_ip:dest_port)", flow_counter, format_flow)

    print()
    print(color("Done.", GREEN, BOLD))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())