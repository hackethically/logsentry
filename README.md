# LogSentry

A Python tool that parses authentication logs, detects brute-force and
password-spraying attacks, and shows the results in a Streamlit dashboard.
Built during my SkillMe cybersecurity internship.

## Legal & Ethical Note

Scanning or attacking systems you do not own or have written permission to
test is illegal. Only analyse logs from systems you own or have written
permission to use. This repo contains **only generated sample logs** with
made-up users and fake IP addresses (`192.168.1.x`, plus `203.0.113.x` and
`198.51.100.x`, which are ranges reserved for documentation). No real personal
data is committed.

## Screenshots

![Dashboard summary and chart](screenshots/dashboard.png)
![Alerts and top IPs](screenshots/alerts.png)

## Features

- **Two log formats:** a simple format and Linux `auth.log` (sshd), with auto-detection in the dashboard
- **Detection rules:** 5+ failures in 2 minutes per IP or user, and password spraying (4+ usernames from one IP). All thresholds are configurable
- **Dashboard (Streamlit):**
  - upload a log, or use the built-in sample incident log
  - summary numbers: lines, login events, successes, failures, alerts
  - failed-logins-per-minute chart, coloured by **private (blue) vs public (red)** IP range
  - alerts table with CSV/JSON download, and top failing IPs
  - warning when an IP **logs in successfully after being flagged**
- **Command line:** CSV/JSON export, clear error messages, `--follow` live mode
- **Safe by design:** malformed lines are skipped and counted; CSV export neutralises formula injection; dashboard never renders log text as HTML; `anonymize_log.py` makes real logs safe to share
- **Tests:** 39 pytest tests, including a dashboard smoke test

## Setup

Requires Python 3.11 or newer.

```
pip install -r requirements.txt
python generate_log.py          # creates the three sample logs
streamlit run app.py            # opens the dashboard in your browser
```

In the dashboard, upload `sample_incident_auth.log` (or tick the built-in sample)
to see the alerts. For the Linux logs, set the year in the sidebar (the sample is 2026).

## Command-line usage

```
python logsentry.py                                       # simple sample log
python logsentry.py --format auth --year 2026             # Linux auth.log sample
python logsentry.py sample_incident_auth.log --format auth --year 2026
python logsentry.py mylog.log --format auth --out-dir results
python logsentry.py live.log --format auth --follow       # watch for new lines
```

Detection settings (`FAIL_THRESHOLD`, `WINDOW_SECONDS`, `SPRAY_USER_THRESHOLD`)
are at the top of `logsentry.py`. Alerts are written to `alerts.csv` and
`alerts.json` (columns: `time, ip, user, count, rule`).

## Incident summary

[INCIDENT.md](INCIDENT.md) walks through the simulated attack in the sample log:
password spraying, then brute force, then a successful login, with a timeline
and recommended defences.

## Using a real log safely

1. Copy it locally: `sudo cp /var/log/auth.log ~/real_auth.log && sudo chown $USER ~/real_auth.log`
2. Files named `real_*.log` are ignored by git (see `.gitignore`).
3. Before sharing any sample, run `python anonymize_log.py real_auth.log safe_auth.log` and read the output.

## Tests

```
python -m pytest
```

## Project files

| File | Purpose |
|---|---|
| `logsentry.py` | parsers, detection rules, export, command-line tool |
| `app.py` | Streamlit dashboard |
| `generate_log.py` | creates the fake sample logs |
| `anonymize_log.py` | makes a safe copy of a real log |
| `test_logsentry.py` | pytest tests |
| `INCIDENT.md` | incident summary for the sample data |

## Limitations

Only sshd password/publickey logins are parsed. Time windows use log
timestamps. The 2-minute rule does not catch slow guessing spread over an hour
(see the detection gap in `INCIDENT.md`).
