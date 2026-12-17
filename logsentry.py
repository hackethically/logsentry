"""LogSentry - authentication log analyser.

Week 1: parse logs          Week 2: detect brute force / password spraying
Week 3: Linux auth.log format, CSV + JSON export, safe error handling, --follow
"""
import argparse
import csv
import io
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ===== DETECTION SETTINGS - change them here, in one place =====
FAIL_THRESHOLD = 5          # failures needed to flag an IP / user
WINDOW_SECONDS = 120        # ...within this many seconds
SPRAY_USER_THRESHOLD = 4    # distinct usernames from one IP => password spraying
TOP_N = 5                   # rows in the "top" lists
FOLLOW_POLL_SECONDS = 0.5   # how often --follow checks for new lines
# ================================================================

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
FORMATS = ("simple", "auth")
DEFAULT_FILES = {"simple": "sample_auth.log", "auth": "sample_syslog_auth.log"}
CSV_FIELDS = ["time", "ip", "user", "count", "rule"]


class LogError(Exception):
    """A problem the user can fix. The message is shown as-is, no traceback."""


# ---------------- format 1: simple (Week 1) ----------------
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<status>SUCCESS|FAILED) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


def parse_line(line):
    """Parse the simple format. Return a dict (with a datetime) or None."""
    match = LOG_PATTERN.match(line.strip())
    if match is None:
        return None
    entry = match.groupdict()
    try:
        entry["time"] = datetime.strptime(entry["timestamp"], TIME_FORMAT)
    except ValueError:          # e.g. month 13
        return None
    return entry


# ---------------- format 2: Linux auth.log (Week 3) ----------------
# Example:
# Dec 12 09:15:32 demo-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.99 port 51234 ssh2
SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
SSH_RESULT = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?"
    r"(?P<user>[\w.-]+) from (?P<ip>[0-9A-Fa-f:.]+) port \d+"
)


def parse_auth_line(line, year):
    """Parse an sshd login line from auth.log. Syslog has no year, so we pass one in."""
    m = SYSLOG_PREFIX.match(line.strip())
    if m is None or not m["proc"].startswith("sshd"):
        return None
    r = SSH_RESULT.match(m["msg"])
    if r is None:
        return None
    try:
        when = datetime.strptime(
            f"{year} {m['month']} {int(m['day'])} {m['clock']}", "%Y %b %d %H:%M:%S")
    except ValueError:          # e.g. Feb 30
        return None
    return {
        "timestamp": when.strftime(TIME_FORMAT),
        "status": "SUCCESS" if r["result"] == "Accepted" else "FAILED",
        "user": r["user"],
        "ip": r["ip"],
        "time": when,
    }


def get_parser(fmt, year):
    """Pick the parser function for --format."""
    if fmt == "simple":
        return parse_line
    return lambda line: parse_auth_line(line, year)


# ---------------- reading files safely ----------------
def open_log(path):
    """Open a log file or raise a LogError with a helpful message."""
    if os.path.isdir(path):
        raise LogError(f"'{path}' is a folder, not a log file.")
    try:
        return open(path, "r", encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise LogError(f"file '{path}' not found. Check the name and folder "
                       f"(current folder: {os.getcwd()}).")
    except PermissionError:
        raise LogError(f"no permission to read '{path}'. For system logs, make a copy "
                       f"first: sudo cp {path} ~/real_auth.log && sudo chown $USER ~/real_auth.log")
    except OSError as e:
        raise LogError(f"could not open '{path}': {e.strerror}")


def analyse_lines(lines, parser, fmt="simple", label="log"):
    """Parse any iterable of lines. Return (entries, stats). Never crashes on bad lines.
    Raises LogError if the input is empty or nothing matched the format."""
    entries = []
    stats = {"total": 0, "malformed": 0, "ignored": 0}
    for line in lines:
        stats["total"] += 1
        entry = parser(line)
        if entry:
            entries.append(entry)
        elif fmt == "auth" and SYSLOG_PREFIX.match(line.strip()):
            stats["ignored"] += 1          # valid syslog line, just not a login event
        else:
            stats["malformed"] += 1

    if stats["total"] == 0:
        raise LogError(f"'{label}' is empty - nothing to analyse.")
    if not entries:
        if stats["ignored"]:
            raise LogError(f"no ssh login events found in '{label}' "
                           f"({stats['ignored']} other log lines were ignored).")
        raise LogError(f"no lines in '{label}' matched --format {fmt}. "
                       f"Did you choose the right format? Options: {', '.join(FORMATS)}.")
    return entries, stats


def read_log(path, parser, fmt="simple"):
    """Read a log file from disk. Return (entries, stats)."""
    try:
        with open_log(path) as f:
            return analyse_lines(f, parser, fmt, label=path)
    except OSError as e:
        raise LogError(f"error while reading '{path}': {e.strerror}")


def detect_format(lines, year):
    """Guess the log format from the first lines. Returns 'simple', 'auth' or None."""
    sample = [l for l in lines if l.strip()][:200]
    simple = sum(1 for l in sample if parse_line(l))
    auth = sum(1 for l in sample if SYSLOG_PREFIX.match(l.strip()))
    if simple == 0 and auth == 0:
        return None
    return "simple" if simple >= auth else "auth"


# Internal (private) address ranges. Anything else counts as "public" (external).
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def ip_scope(ip):
    """'private' (internal), 'public' (external) or 'unknown' (not a valid IP)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    internal = any(addr in n for n in PRIVATE_NETS if n.version == addr.version)
    return "private" if internal else "public"


# ---------------- detection (Week 2) ----------------
def count_failures(entries, field):
    """Counter of failed logins grouped by 'ip' or 'user'."""
    return Counter(e[field] for e in entries if e["status"] == "FAILED")


def find_bursts(entries, field="ip", threshold=FAIL_THRESHOLD,
                window_seconds=WINDOW_SECONDS):
    """Flag any ip/user with >= threshold failures inside the time window."""
    events_by_key = defaultdict(list)
    for e in entries:
        if e["status"] == "FAILED":
            events_by_key[e[field]].append(e)

    window = timedelta(seconds=window_seconds)
    flagged = {}
    for key, events in events_by_key.items():
        events.sort(key=lambda e: e["time"])                 # time order matters
        for i in range(len(events) - threshold + 1):
            if events[i + threshold - 1]["time"] - events[i]["time"] <= window:
                group = [e for e in events[i:]
                         if e["time"] - events[i]["time"] <= window]
                flagged[key] = {
                    "count": len(group),
                    "first": events[i]["time"],
                    "users": sorted({e["user"] for e in group}),
                    "ips": sorted({e["ip"] for e in group}),
                }
                break
    return flagged


def find_spraying(entries, min_users=SPRAY_USER_THRESHOLD,
                  window_seconds=WINDOW_SECONDS):
    """Flag IPs that fail against many different usernames in the window."""
    events_by_ip = defaultdict(list)
    for e in entries:
        if e["status"] == "FAILED":
            events_by_ip[e["ip"]].append((e["time"], e["user"]))

    flagged = {}
    for ip, events in events_by_ip.items():
        events.sort()
        for start_time, _ in events:
            users = {u for t, u in events
                     if 0 <= (t - start_time).total_seconds() <= window_seconds}
            if len(users) >= min_users:
                flagged[ip] = {"users": sorted(users), "first": start_time}
                break
    return flagged


def build_alerts(entries, threshold=FAIL_THRESHOLD, window_seconds=WINDOW_SECONDS,
                 spray_users=SPRAY_USER_THRESHOLD):
    """Run every rule and return alerts as dicts: time, ip, user, count, rule."""
    alerts = []
    for ip, info in find_bursts(entries, "ip", threshold, window_seconds).items():
        alerts.append({"time": info["first"].strftime(TIME_FORMAT), "ip": ip,
                       "user": ",".join(info["users"]), "count": info["count"],
                       "rule": "brute_force_ip"})
    for user, info in find_bursts(entries, "user", threshold, window_seconds).items():
        alerts.append({"time": info["first"].strftime(TIME_FORMAT),
                       "ip": ",".join(info["ips"]), "user": user,
                       "count": info["count"], "rule": "brute_force_user"})
    for ip, info in find_spraying(entries, spray_users, window_seconds).items():
        alerts.append({"time": info["first"].strftime(TIME_FORMAT), "ip": ip,
                       "user": ",".join(info["users"]), "count": len(info["users"]),
                       "rule": "password_spraying"})
    alerts.sort(key=lambda a: (a["time"], a["rule"]))
    return alerts


def suspicious_successes(entries, alerts):
    """Successful logins from an IP AFTER that IP was flagged. This is the
    'did the attacker get in?' question, and the most important one in an incident."""
    flagged = {}
    for a in alerts:
        ips = a["ip"].split(",") if a["rule"] == "brute_force_user" else [a["ip"]]
        when = datetime.strptime(a["time"], TIME_FORMAT)
        for ip in ips:
            flagged[ip] = min(when, flagged.get(ip, when))
    hits = [e for e in entries if e["status"] == "SUCCESS"
            and e["ip"] in flagged and e["time"] >= flagged[e["ip"]]]
    hits.sort(key=lambda e: e["time"])
    return [{"time": e["timestamp"], "ip": e["ip"], "user": e["user"]} for e in hits]


# ---------------- export (Week 3) ----------------
def csv_safe(value):
    """Stop spreadsheet formula injection: a cell starting with = + - @ can run
    as a formula in Excel, and usernames come from untrusted log data."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def alerts_to_csv_text(alerts):
    """Alerts as CSV text (used by the file export and the dashboard download)."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for a in alerts:
        writer.writerow({k: csv_safe(a[k]) for k in CSV_FIELDS})
    return buf.getvalue()


def export_alerts(alerts, out_dir):
    """Write alerts.csv and alerts.json. Returns the two file paths."""
    csv_path = os.path.join(out_dir, "alerts.csv")
    json_path = os.path.join(out_dir, "alerts.json")
    try:
        os.makedirs(out_dir, exist_ok=True)
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            f.write(alerts_to_csv_text(alerts))
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(alerts, f, indent=2)
    except OSError as e:
        raise LogError(f"could not write results to '{out_dir}': {e.strerror}")
    return csv_path, json_path


# ---------------- terminal output ----------------
def print_top(title, counter):
    print(f"\n{title}")
    for key, n in counter.most_common(TOP_N):
        print(f"  {key:<15} {n} failures")


def print_table(headers, rows):
    """Print a left-aligned text table."""
    cells = [[str(c) if len(str(c)) <= 32 else str(c)[:31] + "…" for c in row] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in cells)) for i, h in enumerate(headers)]
    line = "  ".join("-" * w for w in widths)
    print("  ".join(h.upper().ljust(w) for h, w in zip(headers, widths)))
    print(line)
    for r in cells:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)))


def print_report(path, fmt, entries, stats, alerts):
    success = sum(1 for e in entries if e["status"] == "SUCCESS")
    print("=== Summary ===")
    print(f"File               : {path} (format: {fmt})")
    print(f"Total lines read   : {stats['total']}")
    print(f"Valid lines parsed : {len(entries)}")
    print(f"Successful logins  : {success}")
    print(f"Failed logins      : {len(entries) - success}")
    print(f"Malformed (skipped): {stats['malformed']}")
    if fmt == "auth":
        print(f"Other lines ignored: {stats['ignored']}")

    print_top(f"=== Top {TOP_N} IPs by failed logins ===", count_failures(entries, "ip"))
    print_top(f"=== Top {TOP_N} users by failed logins ===", count_failures(entries, "user"))

    print(f"\n=== Alerts (>= {FAIL_THRESHOLD} failures within {WINDOW_SECONDS}s; "
          f"spraying = {SPRAY_USER_THRESHOLD}+ users) ===")
    if alerts:
        print_table(["time", "rule", "ip", "user", "count"],
                    [[a["time"], a["rule"], a["ip"], a["user"], a["count"]] for a in alerts])
    else:
        print("No alerts - nothing suspicious found.")


# ---------------- --follow mode (stretch goal) ----------------
def alert_key(a):
    """Identity of an alert, so we print each new attack once, not on every line."""
    return (a["rule"], a["user"] if a["rule"] == "brute_force_user" else a["ip"])


def follow(path, parser):
    """Watch a log file like `tail -f` and print alerts as new lines arrive."""
    recent, active = [], set()
    with open_log(path) as f:
        f.seek(0, os.SEEK_END)                      # only look at NEW lines
        print(f"Watching {path} - press Ctrl+C to stop.", flush=True)
        try:
            while True:
                pos = f.tell()
                line = f.readline()
                if not line or not line.endswith("\n"):
                    f.seek(pos)                     # nothing yet / half-written line
                    try:
                        if os.path.getsize(path) < pos:
                            f.seek(0)               # file was rotated or truncated
                    except FileNotFoundError:
                        pass                        # being rotated; try again shortly
                    time.sleep(FOLLOW_POLL_SECONDS)
                    continue
                entry = parser(line)
                if not entry:
                    continue
                recent.append(entry)
                newest = entry["time"]
                recent = [e for e in recent
                          if abs((newest - e["time"]).total_seconds()) <= WINDOW_SECONDS]
                if entry["status"] != "FAILED":
                    continue
                alerts = build_alerts(recent)
                for a in alerts:
                    if alert_key(a) not in active:
                        print(f"[ALERT] {a['time']}  {a['rule']}  ip={a['ip']}  "
                              f"user={a['user']}  count={a['count']}", flush=True)
                active = {alert_key(a) for a in alerts}
        except KeyboardInterrupt:
            print("\nStopped.")


# ---------------- main ----------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="Analyse an authentication log.")
    ap.add_argument("logfile", nargs="?", help="path to the log file "
                    "(default: the sample file for the chosen format)")
    ap.add_argument("--format", choices=FORMATS, default="simple",
                    help="simple = LogSentry sample format, auth = Linux auth.log")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="year for auth.log lines, which have none (default: this year)")
    ap.add_argument("--out-dir", default=".", help="where to write alerts.csv / alerts.json")
    ap.add_argument("--follow", action="store_true",
                    help="watch the file and print alerts as new lines appear")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every parsed line")
    args = ap.parse_args(argv)

    path = args.logfile or DEFAULT_FILES[args.format]
    parser = get_parser(args.format, args.year)

    try:
        if args.follow:
            follow(path, parser)
            return 0
        entries, stats = read_log(path, parser, args.format)
        if args.verbose:
            for e in entries:
                print(f"{e['timestamp']} | {e['user']:<10} | {e['ip']:<15} | {e['status']}")
        alerts = build_alerts(entries)
        print_report(path, args.format, entries, stats, alerts)
        csv_path, json_path = export_alerts(alerts, args.out_dir)
        print(f"\nExported {len(alerts)} alert(s) to {csv_path} and {json_path}")
    except LogError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
