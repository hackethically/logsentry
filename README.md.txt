# LogSentry

A beginner Python tool that parses authentication logs and detects brute-force
login attempts. Built during my SkillMe cybersecurity internship.

## Legal & Ethical Note

Scanning or attacking systems you do not own or have written permission to
test is illegal. This project uses only generated sample logs with made-up
users and private IP addresses (192.168.1.x). Only analyse logs from systems
you own or have written permission to use.

## Week 1: Log parser

- Reads a log file line by line
- Extracts timestamp, username, IP and result with a regular expression
- Skips and counts malformed lines instead of crashing

## Week 2: Brute-force detection

- Counts failed logins per IP and per user (top 5)
- Flags an IP or user with 5+ failures within 2 minutes
- Flags password spraying: one IP failing against 4+ different usernames
- Threshold and window are set at the top of logsentry.py

## Log format

2026-12-12 09:00:41 FAILED user=bob ip=192.168.1.23

## Usage

python generate_log.py
python logsentry.py
python logsentry.py -v          (print every parsed line)
python logsentry.py other.log   (analyse another log)

## Tests

pip install pytest
python -m pytest