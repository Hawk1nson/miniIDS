#!/usr/bin/env python3
"""
top_talkers.py

Show top source/destination IPs, ports, and signatures based on Suricata eve.json alerts,
with colored terminal output.
"""

import json
from collections import Counter
from pathlib import Path
import argparse

# ANSI color codes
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
        description="Show top talkers and ports based on Suricata eve.json alerts"
    )
    parser.add_argument(
        "-f", "--file",
        default="/var/log/suricata/eve.json",
        help="Path to eve.json (default: /var/log/suricata/eve.json)"
    )
    parser.add_argument(
        "--top", type=int, default=10,
        help="Number of top entries to show (default: 10)"
    )
    return parser.parse_args()


def main():
    args = parse_args()
    eve_path = Path(args.file)
    if not eve_path.exists():
        print(color(f"[!] EVE file not found: {eve_path}", RED, BOLD))
        return 1

    src_counter = Counter()
    dst_counter = Counter()
    port_counter = Counter()
    sig_counter = Counter()

    total_alerts = 0

    print(color(f"[*] Reading EVE file: {eve_path}", CYAN))

    with eve_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "alert":
                continue

            total_alerts += 1

            src_ip = event.get("src_ip", "UNKNOWN_SRC")
            dst_ip = event.get("dest_ip", "UNKNOWN_DST")
            dst_port = event.get("dest_port")
            alert = event.get("alert", {})
            signature = alert.get("signature", "UNKNOWN_SIGNATURE")

            src_counter[src_ip] += 1
            dst_counter[dst_ip] += 1
            if dst_port is not None:
                port_counter[dst_port] += 1
            sig_counter[signature] += 1

    print()
    print(color("=================================", BOLD, CYAN))
    print(color(" Top Talkers (based on alerts) ", BOLD, CYAN))
    print(color("=================================", BOLD, CYAN))
    print(f"Total alerts: {color(total_alerts, YELLOW if total_alerts else DIM, BOLD)}")

    def show(title, counter, formatter=str):
        print()
        print(color(title, BOLD, MAGENTA))
        print(color("-" * len(title), MAGENTA))
        if not counter:
            print(color("  (no data)", DIM))
            return
        for item, count in counter.most_common(args.top):
            count_str = color(f"{count:6}", CYAN)
            print(f"{count_str}  {formatter(item)}")

    show("Top Source IPs", src_counter)
    show("Top Destination IPs", dst_counter)
    show("Top Destination Ports", port_counter, lambda p: f"port {p}")
    show("Top Signatures", sig_counter)

    print()
    print(color("Done.", GREEN, BOLD))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())