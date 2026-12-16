# LogSentry

A beginner-friendly Python tool that parses authentication logs, detects
brute-force and password-spraying attempts, and exports the findings.
Built during my SkillMe cybersecurity internship.

## Legal & Ethical Note

Scanning or attacking systems you do not own or have written permission to
test is illegal. Only analyse logs from systems you own or have written
permission to use. This repo contains **only generated sample logs** with
made-up users and private IP addresses (192.168.1.x). No real personal data
is committed.

## Features

- **Week 1:** parses a simple log format with regular expressions; skips and counts malformed lines
- **Week 2:** counts failed logins per IP and user; flags 5+ failures within 2 minutes; flags password spraying (4+ usernames from one IP); 13 pytest tests
- **Week 3:**
  - second parser for Linux `auth.log` (sshd) lines, chosen with `--format`
  - alerts exported to `alerts.csv` and `alerts.json` (time, ip, user, count, rule)
  - clear messages for missing, empty, unreadable or wrong-format files (no tracebacks)
  - CSV export neutralises spreadsheet formula injection from untrusted usernames
  - `--follow` mode that watches a log file and prints alerts as new lines arrive
  - `anonymize_log.py` to make a safe copy of a real log

## Usage

```
python generate_log.py                                   # creates both sample logs
python logsentry.py                                      # simple format
python logsentry.py --format auth --year 2026            # Linux auth.log format
python logsentry.py mylog.log --format auth --out-dir results
python logsentry.py -v                                   # print every parsed line
python logsentry.py live.log --format auth --follow      # watch for new lines (Ctrl+C to stop)
```

auth.log lines have no year, so use `--year` (default: current year).
The sample file is from 2026.

Detection settings (`FAIL_THRESHOLD`, `WINDOW_SECONDS`, `SPRAY_USER_THRESHOLD`)
are at the top of `logsentry.py`.

## Log formats

Simple:
```
2026-12-12 09:00:41 FAILED user=bob ip=192.168.1.23
```
Linux auth.log:
```
Dec 12 09:15:32 demo-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.99 port 51234 ssh2
```

## Using a real log safely

1. On Ubuntu/WSL the log is usually `/var/log/auth.log` and needs sudo:
   `sudo cp /var/log/auth.log ~/real_auth.log && sudo chown $USER ~/real_auth.log`
2. Analyse it locally. Files named `real_*.log` are ignored by git (see `.gitignore`).
3. Before committing any sample from it, run
   `python anonymize_log.py real_auth.log safe_auth.log`, then read the output.

## Output files

`alerts.csv` / `alerts.json` columns: `time, ip, user, count, rule`
Rules: `brute_force_ip`, `brute_force_user`, `password_spraying`.

## Tests

```
pip install pytest
python -m pytest
```

## Limitations

Window rules use log timestamps, not the clock. Only sshd password/publickey
logins are parsed. `--follow` alerts once per attack and re-alerts if the attacker stops and returns.
