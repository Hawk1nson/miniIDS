#!/usr/bin/env python3
"""
daily_summary.py

Generate a daily summary of Suricata alerts and save it to:
  - A text file
  - An HTML report (nice for browsers/slides)

Also prints a colored summary to the terminal.
Automatically opens the HTML report in your browser (if GUI exists).
"""

import json
from collections import Counter
from pathlib import Path
import argparse
from datetime import datetime, date
import subprocess

# ANSI colors for terminal output
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"
RED = "\033[31m"


def color(text: str, *styles: str) -> str:
    if not styles:
        return str(text)
    return "".join(styles) + str(text) + RESET


def parse_args():
    parser = argparse.ArgumentParser(
        description="Generate a daily summary of Suricata alerts"
    )
    parser.add_argument(
        "-f", "--file",
        default="/var/log/suricata/eve.json",
        help="Path to eve.json (default: /var/log/suricata/eve.json)",
    )
    parser.add_argument(
        "--date",
        help="Date to summarize in YYYY-MM-DD (default: today)",
    )
    parser.add_argument(
        "--out-dir",
        default=str(Path.home() / "ids-python" / "reports"),
        help="Directory to save summary files (default: ~/ids-python/reports)",
    )
    return parser.parse_args()


def parse_event_date(ts: str):
    # EVE timestamps are ISO8601; we just care about YYYY-MM-DD
    if not ts or len(ts) < 10:
        return None
    try:
        return datetime.strptime(ts[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def build_text_report(target_date, total_alerts, sig_counter, src_counter, dst_counter):
    lines = []
    title = f"Suricata Daily Alert Summary for {target_date.isoformat()}"
    lines.append(title)
    lines.append("=" * len(title))
    lines.append(f"Total alerts: {total_alerts}")
    if total_alerts == 0:
        lines.append("")
        lines.append("No alerts for this day in the current EVE file.")
    else:
        def add_section(t, counter, max_items=10):
            lines.append("")
            lines.append(t)
            lines.append("-" * len(t))
            for item, count in counter.most_common(max_items):
                lines.append(f"{count:6}  {item}")

        add_section("Top Signatures", sig_counter)
        add_section("Top Source IPs", src_counter)
        add_section("Top Destination IPs", dst_counter)

    return "\n".join(lines)


def build_html_report(target_date, total_alerts, sig_counter, src_counter, dst_counter):
    title = f"Suricata Daily Alert Summary for {target_date.isoformat()}"

    def table_html(counter, max_items=10):
        rows = []
        rows.append("<table>")
        rows.append("<thead><tr><th>Count</th><th>Value</th></tr></thead>")
        rows.append("<tbody>")
        for item, count in counter.most_common(max_items):
            rows.append(
                f"<tr><td>{count}</td><td>{item}</td></tr>"
            )
        rows.append("</tbody></table>")
        return "\n".join(rows)

    html_lines = []
    html_lines.append("<!DOCTYPE html>")
    html_lines.append("<html lang='en'>")
    html_lines.append("<head>")
    html_lines.append("<meta charset='utf-8'>")
    html_lines.append(f"<title>{title}</title>")
    # Inline CSS
    html_lines.append("<style>")
    html_lines.append("""
        body {
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            background-color: #0b1020;
            color: #e4e8ff;
            margin: 0;
            padding: 1.5rem;
        }
        h1 {
            color: #7dd3fc;
            border-bottom: 1px solid #1f2937;
            padding-bottom: 0.5rem;
        }
        h2 {
            color: #a5b4fc;
            margin-top: 1.5rem;
        }
        p.meta {
            color: #9ca3af;
        }
        .summary-box {
            background: #111827;
            border-radius: 0.75rem;
            padding: 1rem 1.25rem;
            margin-bottom: 1.5rem;
            border: 1px solid #1f2937;
        }
        .summary-box span.label {
            color: #9ca3af;
        }
        .summary-box span.value {
            font-weight: 600;
        }
        table {
            border-collapse: collapse;
            width: 100%;
            max-width: 900px;
            background: #020617;
            border-radius: 0.75rem;
            overflow: hidden;
            margin-top: 0.5rem;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.4);
        }
        th, td {
            padding: 0.55rem 0.75rem;
            text-align: left;
            border-bottom: 1px solid #111827;
            font-size: 0.9rem;
        }
        th {
            background-color: #111827;
            color: #e5e7eb;
            font-weight: 600;
        }
        tr:nth-child(even) td {
            background-color: #020617;
        }
        tr:nth-child(odd) td {
            background-color: #020314;
        }
        .no-alerts {
            color: #fbbf24;
            margin-top: 1rem;
        }
        .footer {
            margin-top: 2rem;
            color: #6b7280;
            font-size: 0.8rem;
        }
    """)
    html_lines.append("</style>")
    html_lines.append("</head>")
    html_lines.append("<body>")

    html_lines.append(f"<h1>{title}</h1>")
    html_lines.append("<div class='summary-box'>")
    html_lines.append(f"<p class='meta'><span class='label'>Report date: </span><span class='value'>{target_date.isoformat()}</span></p>")
    html_lines.append(f"<p class='meta'><span class='label'>Total alerts: </span><span class='value'>{total_alerts}</span></p>")
    html_lines.append("</div>")

    if total_alerts == 0:
        html_lines.append("<p class='no-alerts'>No alerts for this day in the current EVE file.</p>")
    else:
        html_lines.append("<h2>Top Signatures</h2>")
        html_lines.append(table_html(sig_counter))

        html_lines.append("<h2>Top Source IPs</h2>")
        html_lines.append(table_html(src_counter))

        html_lines.append("<h2>Top Destination IPs</h2>")
        html_lines.append(table_html(dst_counter))

    html_lines.append("<div class='footer'>Generated by Mini-IDS daily_summary.py</div>")
    html_lines.append("</body></html>")

    return "\n".join(html_lines)


def main():
    args = parse_args()
    eve_path = Path(args.file)
    if not eve_path.exists():
        print(color(f"[!] EVE file not found: {eve_path}", RED, BOLD))
        return 1

    # Determine report date
    if args.date:
        try:
            target_date = datetime.strptime(args.date, "%Y-%m-%d").date()
        except ValueError:
            print(color("[!] Invalid --date format, expected YYYY-MM-DD", RED, BOLD))
            return 1
    else:
        target_date = date.today()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    sig_counter = Counter()
    src_counter = Counter()
    dst_counter = Counter()
    total_alerts = 0

    # Read eve.json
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

            ts = event.get("timestamp")
            d = parse_event_date(ts)
            if d != target_date:
                continue

            total_alerts += 1

            src = event.get("src_ip", "UNKNOWN_SRC")
            dst = event.get("dest_ip", "UNKNOWN_DST")
            alert = event.get("alert", {})
            sig = alert.get("signature", "UNKNOWN_SIGNATURE")

            src_counter[src] += 1
            dst_counter[dst] += 1
            sig_counter[sig] += 1

    # Build reports
    text_report = build_text_report(target_date, total_alerts, sig_counter, src_counter, dst_counter)
    html_report = build_html_report(target_date, total_alerts, sig_counter, src_counter, dst_counter)

    # ---- Terminal colored output ----
    title = f"Suricata Daily Alert Summary for {target_date.isoformat()}"
    print(color(title, BOLD, CYAN))
    print(color("=" * len(title), CYAN))
    total_style = YELLOW if total_alerts else DIM
    print(color(f"Total alerts: {total_alerts}", total_style))

    if total_alerts == 0:
        print(color("No alerts for this day in the current EVE file.", YELLOW))
    else:
        def print_section(title, counter, max_items=10):
            print()
            print(color(title, BOLD, MAGENTA))
            print(color("-" * len(title), MAGENTA))
            for item, count in counter.most_common(max_items):
                print(f"{color(count, CYAN):6}  {item}")

        print_section("Top Signatures", sig_counter)
        print_section("Top Source IPs", src_counter)
        print_section("Top Destination IPs", dst_counter)

    # ---- Save files ----
    txt_file = out_dir / f"daily_summary_{target_date.isoformat()}.txt"
    html_file = out_dir / f"daily_summary_{target_date.isoformat()}.html"

    txt_file.write_text(text_report, encoding="utf-8")
    html_file.write_text(html_report, encoding="utf-8")

    print()
    print(color(f"[+] Saved text summary to  {txt_file}", GREEN, BOLD))
    print(color(f"[+] Saved HTML summary to  {html_file}", GREEN, BOLD))

    # ---- Auto-open HTML report ----
    try:
        subprocess.Popen(["xdg-open", str(html_file)])
        print(color("[+] Opening HTML report in browser...", CYAN, BOLD))
    except Exception as e:
        print(color(f"[!] Could not auto-open browser: {e}", RED))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())