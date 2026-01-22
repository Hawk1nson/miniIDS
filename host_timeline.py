#!/usr/bin/env python3
"""
host_timeline.py

Show a timeline of Suricata events for a given host IP, with colored output.
"""

import json
from pathlib import Path
import argparse

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"


def color(text: str, *styles: str) -> str:
    if not styles:
        return str(text)
    return "".join(styles) + str(text) + RESET


def parse_args():
    parser = argparse.ArgumentParser(
        description="Show a timeline of Suricata events for a given host IP"
    )
    parser.add_argument(
        "-f",
        "--file",
        default="/var/log/suricata/eve.json",
        help="Path to eve.json (default: /var/log/suricata/eve.json)",
    )
    parser.add_argument(
        "--ip",
        required=True,
        help="IP address to build a timeline for",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Max events to display (default: 50)",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    eve_path = Path(args.file)
    target_ip = args.ip

    if not eve_path.exists():
        print(color(f"[!] EVE file not found: {eve_path}", RED, BOLD))
        return 1

    events = []

    print(color(f"[*] Reading EVE file: {eve_path}", CYAN))
    print(color(f"[*] Building timeline for host: {target_ip}", CYAN))

    with eve_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            src_ip = event.get("src_ip")
            dest_ip = event.get("dest_ip")

            # Only include events that involve this IP
            if src_ip != target_ip and dest_ip != target_ip:
                continue

            ts = event.get("timestamp", "NO_TIMESTAMP")
            event_type = event.get("event_type", "unknown")
            dest_port = event.get("dest_port")

            if dest_port is not None:
                conn = f"{src_ip} -> {dest_ip}:{dest_port}"
            else:
                conn = f"{src_ip} -> {dest_ip}"

            alert = event.get("alert")
            if alert:
                sig = alert.get("signature", "UNKNOWN_SIGNATURE")
                summary = color("[ALERT]", RED, BOLD) + " " + color(sig, MAGENTA)
            else:
                summary = color(f"[{event_type}]", YELLOW)

            events.append((ts, conn, summary))

    if not events:
        print(color("No events found for that host.", YELLOW))
        return 0

    # Sort chronologically
    events.sort(key=lambda x: x[0])

    print()
    print(color(f"Timeline for host {target_ip}", BOLD, CYAN))
    print(color("=" * 40, CYAN))

    for i, (ts, conn, summary) in enumerate(events, start=1):
        if i > args.limit:
            print()
            print(
                color(
                    f"[+] Limit reached ({args.limit} events). Use --limit N to show more.",
                    DIM,
                )
            )
            break
        ts_str = color(ts, DIM)
        conn_str = color(f"{conn:40}", CYAN)
        print(f"{ts_str}  {conn_str}  {summary}")

    print()
    print(color("Done.", GREEN, BOLD))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())