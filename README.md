<<<<<<< HEAD
# logsentry
=======
# LogSentry

A beginner Python tool that parses authentication logs into structured data.
Week 1 of my SkillMe cybersecurity internship.

## Legal & Ethical Note

Scanning or attacking systems you do not own or have written permission to
test is illegal. This project uses **only generated sample logs** with made-up
users and private IP addresses (`192.168.1.x`). Only analyse logs from systems
you own or have written permission to use.

## What it does

- Reads a log file line by line
- Extracts timestamp, username, IP address and result using a regular expression
- Stores each parsed line as a dictionary
- Prints a summary: total, successful, failed and malformed lines
- Skips and counts malformed lines instead of crashing

## Log format

```
2026-12-12 09:00:41 FAILED user=bob ip=192.168.1.23
```

## Usage

```bash
python generate_log.py            # creates sample_auth.log
python logsentry.py               # parses sample_auth.log
python logsentry.py other.log     # parse any log in the same format
```

## What I learned

- Why defenders read authentication logs
- Reading files safely with `with open(...)`
- Regular expressions with named groups
- Handling bad input without crashing

## Next steps

Detect brute-force attempts by counting failed logins per IP.
>>>>>>> ad5a191 (Week 1: log parser)
