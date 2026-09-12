# miniIDS

Lightweight intrusion detection toolkit built for ICS 460. A set of Python CLI scripts that parse [Suricata](https://suricata.io/) `eve.json` alert logs and surface what matters: scanners, noisy hosts, live alerts, and daily activity summaries.

## What it does

Suricata generates a lot of raw alert data. These scripts turn that data into readable, actionable output — no SIEM required.

| Script | Purpose |
|---|---|
| `scanner_detector.py` | Flags likely port scanners / noisy hosts based on alert volume, unique ports, and destinations hit |
| `live_alerts.py` | Tails `eve.json` in real time, printing new alerts as they happen with color-coded severity |
| `alert_summary.py` | Summarizes alerts (top signatures, counts) |
| `daily_summary.py` | Rolls up a day's worth of alerts into a report |
| `host_timeline.py` | Builds a timeline of alert activity per host |
| `top_talkers.py` | Ranks hosts by alert/traffic volume |

## Example: scanner_detector.py

```bash
python3 scanner_detector.py -f /var/log/suricata/eve.json --min-alerts 20 --min-ports 10
```

Outputs a color-coded table of suspicious source IPs, with per-IP breakdowns of alert counts, unique ports/destinations hit, and top-triggered signatures.

## Example: live_alerts.py

```bash
python3 live_alerts.py -f /var/log/suricata/eve.json
```

Streams new Suricata alerts to the terminal in real time, with severity-based coloring (HIGH/MED/LOW).

## Requirements

- Python 3
- A running Suricata instance producing `eve.json` (default path: `/var/log/suricata/eve.json`)
- No external dependencies — standard library only

## Background

Built as the term project for ICS 460 (see the included presentation and report PDF for full writeup, methodology, and results).

## Status

Functional prototype / coursework project. Not hardened for production use.
