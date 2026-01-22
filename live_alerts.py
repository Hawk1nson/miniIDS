#!/usr/bin/env python3
"""
live_alerts.py

Follow Suricata eve.json and print new alerts in real time (with colored output).
"""

import json
from pathlib import Path
import argparse
import time
import os
import sys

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
        description="Follow Suricata eve.json and print new alerts in real time"
    )
    parser.add_argument(
        "-f", "--file",
        default="/var/log/suricata/eve.json",
        help="Path to eve.json (default: /var/log/suricata/eve.json)"
    )
    parser.add_argument(
        "--since-beginning",
        action="store_true",
        help="Start from beginning of file instead of only new alerts"
    )
    return parser.parse_args()


def severity_label(alert: dict) -> str:
    """Return a colored severity label based on Suricata severity field."""
    sev = alert.get("severity")
    if sev == 1:
        return color("[HIGH]", RED, BOLD)
    elif sev == 2:
        return color("[MED ]", YELLOW, BOLD)
    elif sev == 3:
        return color("[LOW ]", GREEN)
    else:
        return color("[UNK ]", DIM)


def format_alert(event: dict) -> str:
    ts = event.get("timestamp", "NO_TIMESTAMP")
    src = event.get("src_ip", "UNKNOWN_SRC")
    dst = event.get("dest_ip", "UNKNOWN_DST")
    dport = event.get("dest_port")

    if dport is not None:
        flow = f"{src} -> {dst}:{dport}"
    else:
        flow = f"{src} -> {dst}"

    alert = event.get("alert", {})
    sig = alert.get("signature", "UNKNOWN_SIGNATURE")

    ts_str = color(ts, DIM)
    flow_str = color(f"{flow:40}", CYAN)
    sev_str = severity_label(alert)
    sig_str = color(sig, MAGENTA)

    return f"{ts_str}  {flow_str}  {sev_str} {sig_str}"


def follow_file(path: Path, from_start: bool = False):
    with path.open("r", encoding="utf-8") as f:
        if not from_start:
            f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def main():
    args = parse_args()
    eve_path = Path(args.file)
    if not eve_path.exists():
        print(color(f"[!] EVE file not found: {eve_path}", RED, BOLD))
        return 1

    print(color(f"[*] Watching {eve_path} for new alerts (Ctrl+C to stop)", CYAN, BOLD))

    try:
        for line in follow_file(eve_path, from_start=args.since_beginning):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "alert":
                continue

            print(format_alert(event))
            sys.stdout.flush()
    except KeyboardInterrupt:
        print()
        print(color("[+] Stopped live alert monitor.", GREEN, BOLD))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())