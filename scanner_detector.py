#!/usr/bin/env python3
"""
scanner_detector.py

Analyze Suricata EVE JSON alerts and look for "noisy" / scanner-like source IPs,
with colored terminal output.
"""

import json
from collections import Counter, defaultdict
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
    """Wrap text in ANSI color/style codes."""
    if not styles:
        return str(text)
    return "".join(styles) + str(text) + RESET


def parse_args():
    parser = argparse.ArgumentParser(
        description="Detect likely port scanners / noisy hosts from Suricata eve.json alerts"
    )
    parser.add_argument(
        "-f",
        "--file",
        default="/var/log/suricata/eve.json",
        help="Path to eve.json (default: /var/log/suricata/eve.json)",
    )
    parser.add_argument(
        "--min-alerts",
        type=int,
        default=20,
        help="Minimum total alerts from a source IP to consider it suspicious (default: 20)",
    )
    parser.add_argument(
        "--min-ports",
        type=int,
        default=10,
        help="Minimum unique destination ports from a source IP to consider it suspicious (default: 10)",
    )
    parser.add_argument(
        "--min-dests",
        type=int,
        default=1,
        help="Minimum unique destination IPs from a source IP (default: 1)",
    )
    parser.add_argument(
        "--top-sigs",
        type=int,
        default=5,
        help="How many top signatures to show per suspicious IP (default: 5)",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    eve_path = Path(args.file)

    if not eve_path.exists():
        print(color(f"[!] EVE file not found: {eve_path}", RED, BOLD))
        return 1

    # stats[src_ip] = { "alerts", "ports", "dests", "sigs" }
    stats = defaultdict(
        lambda: {
            "alerts": 0,
            "ports": set(),
            "dests": set(),
            "sigs": Counter(),
        }
    )

    total_alerts = 0

    print(color(f"[*] Reading EVE file: {eve_path}", CYAN))

    with eve_path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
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

            src_ip = event.get("src_ip")
            dest_ip = event.get("dest_ip")
            dest_port = event.get("dest_port")
            alert = event.get("alert", {})
            signature = alert.get("signature", "UNKNOWN_SIGNATURE")

            if not src_ip:
                continue

            entry = stats[src_ip]
            entry["alerts"] += 1

            if dest_port is not None:
                entry["ports"].add(dest_port)
            if dest_ip:
                entry["dests"].add(dest_ip)

            entry["sigs"][signature] += 1

    print()
    print(color("=======================================", BOLD, CYAN))
    print(color(" Suricata Scanner / Noisy Host Detector ", BOLD, CYAN))
    print(color("=======================================", BOLD, CYAN))
    print(
        f"Total alert events processed: "
        f"{color(total_alerts, YELLOW if total_alerts else DIM, BOLD)}"
    )
    print(
        "Thresholds: "
        f"min_alerts={args.min_alerts}, "
        f"min_ports={args.min_ports}, "
        f"min_dests={args.min_dests}"
    )

    suspicious = []

    for src_ip, entry in stats.items():
        num_alerts = entry["alerts"]
        num_ports = len(entry["ports"])
        num_dests = len(entry["dests"])

        if (
            num_alerts >= args.min_alerts
            and num_ports >= args.min_ports
            and num_dests >= args.min_dests
        ):
            suspicious.append((src_ip, num_alerts, num_ports, num_dests, entry["sigs"]))

    if not suspicious:
        print()
        print(
            color(
                "No source IPs met the suspicious thresholds with current settings.",
                YELLOW,
            )
        )
        print(
            color(
                "Try lowering --min-alerts or --min-ports if you want to be more sensitive.",
                DIM,
            )
        )
        return 0

    suspicious.sort(key=lambda x: x[1], reverse=True)

    print()
    print(color("Suspicious Source IPs (potential scanners / noisy hosts)", BOLD, MAGENTA))
    print(color("-" * 64, MAGENTA))
    header = f"{'Src IP':<18} {'Alerts':>8} {'Ports':>8} {'Dests':>8}"
    print(color(header, BOLD))
    print(color("-" * len(header), DIM))

    for src_ip, num_alerts, num_ports, num_dests, sigs in suspicious:
        alerts_str = color(
            f"{num_alerts:>8}",
            RED if num_alerts >= args.min_alerts * 2 else CYAN,
        )
        ports_str = color(
            f"{num_ports:>8}",
            YELLOW if num_ports >= args.min_ports * 2 else CYAN,
        )
        dests_str = color(f"{num_dests:>8}", GREEN)
        print(f"{src_ip:<18} {alerts_str} {ports_str} {dests_str}")

    print()
    print(color("Details per suspicious source IP", BOLD, MAGENTA))
    print(color("--------------------------------", MAGENTA))

    for src_ip, num_alerts, num_ports, num_dests, sigs in suspicious:
        print()
        print(color(f"Source IP: {src_ip}", BOLD, CYAN))
        print(
            f"  Total alerts : "
            f"{color(num_alerts, RED if num_alerts >= args.min_alerts * 2 else CYAN)}"
        )
        print(
            f"  Unique ports : "
            f"{color(num_ports, YELLOW if num_ports >= args.min_ports * 2 else CYAN)}"
        )
        print(f"  Unique dests : {color(num_dests, GREEN)}")
        print(color("  Top signatures:", BOLD))
        for sig, count in sigs.most_common(args.top_sigs):
            print(f"    {color(count, CYAN):>6}  {sig}")

    print()
    print(color("Done.", GREEN, BOLD))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())