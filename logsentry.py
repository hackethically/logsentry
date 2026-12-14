"""LogSentry - Week 1: log parser. Week 2: brute-force detection."""
import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ===== DETECTION SETTINGS - change them here, in one place =====
FAIL_THRESHOLD = 5          # failures needed to flag an IP / user
WINDOW_SECONDS = 120        # ...within this many seconds
SPRAY_USER_THRESHOLD = 4    # distinct usernames from one IP => password spraying
TOP_N = 5                   # how many rows in the "top" lists
# ================================================================

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<status>SUCCESS|FAILED) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


# ---------------- Week 1: parsing ----------------
def parse_line(line):
    """Return a dict (with a datetime under 'time') or None if invalid."""
    match = LOG_PATTERN.match(line.strip())
    if match is None:
        return None
    entry = match.groupdict()
    try:
        entry["time"] = datetime.strptime(entry["timestamp"], TIME_FORMAT)
    except ValueError:          # e.g. month 13
        return None
    return entry


def parse_file(path):
    """Return (entries, malformed_count)."""
    entries, malformed = [], 0
    with open(path, "r") as f:
        for line in f:
            entry = parse_line(line)
            if entry:
                entries.append(entry)
            else:
                malformed += 1
    return entries, malformed


# ---------------- Week 2: detection ----------------
def count_failures(entries, field):
    """Counter of failed logins grouped by 'ip' or 'user'."""
    return Counter(e[field] for e in entries if e["status"] == "FAILED")


def find_bursts(entries, field="ip", threshold=FAIL_THRESHOLD,
                window_seconds=WINDOW_SECONDS):
    """Flag any ip/user with >= threshold failures inside the time window.
    Returns {key: {"count": n, "first": datetime}}."""
    times_by_key = defaultdict(list)
    for e in entries:
        if e["status"] == "FAILED":
            times_by_key[e[field]].append(e["time"])

    window = timedelta(seconds=window_seconds)
    flagged = {}
    for key, times in times_by_key.items():
        times.sort()                                   # time order matters
        for i in range(len(times) - threshold + 1):
            # the oldest failure in this group of `threshold` vs the newest
            if times[i + threshold - 1] - times[i] <= window:
                count = sum(1 for t in times[i:] if t - times[i] <= window)
                flagged[key] = {"count": count, "first": times[i]}
                break
    return flagged


def find_spraying(entries, min_users=SPRAY_USER_THRESHOLD,
                  window_seconds=WINDOW_SECONDS):
    """Flag IPs that fail against many different usernames in the window."""
    events_by_ip = defaultdict(list)
    for e in entries:
        if e["status"] == "FAILED":
            events_by_ip[e["ip"]].append((e["time"], e["user"]))

    window = timedelta(seconds=window_seconds)
    flagged = {}
    for ip, events in events_by_ip.items():
        events.sort()
        for start_time, _ in events:
            users = {u for t, u in events if 0 <= (t - start_time).total_seconds() <= window.total_seconds()}
            if len(users) >= min_users:
                flagged[ip] = {"users": sorted(users), "first": start_time}
                break
    return flagged


# ---------------- reporting ----------------
def print_top(title, counter):
    print(f"\n{title}")
    for key, n in counter.most_common(TOP_N):
        print(f"  {key:<15} {n} failures")


def main():
    parser = argparse.ArgumentParser(description="Parse and analyse an authentication log.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="print every parsed line")
    args = parser.parse_args()

    try:
        entries, malformed = parse_file(args.logfile)
    except FileNotFoundError:
        print(f"Error: file '{args.logfile}' not found.")
        return

    if args.verbose:
        for e in entries:
            print(f"{e['timestamp']} | {e['user']:<8} | {e['ip']:<14} | {e['status']}")

    success = sum(1 for e in entries if e["status"] == "SUCCESS")
    failed = len(entries) - success

    print("=== Summary ===")
    print(f"Total lines read   : {len(entries) + malformed}")
    print(f"Valid lines parsed : {len(entries)}")
    print(f"Successful logins  : {success}")
    print(f"Failed logins      : {failed}")
    print(f"Malformed (skipped): {malformed}")

    print_top(f"=== Top {TOP_N} IPs by failed logins ===", count_failures(entries, "ip"))
    print_top(f"=== Top {TOP_N} users by failed logins ===", count_failures(entries, "user"))

    print(f"\n=== Alerts (>= {FAIL_THRESHOLD} failures within {WINDOW_SECONDS}s) ===")
    alerts = find_bursts(entries, "ip")
    for ip, info in alerts.items():
        print(f"  [ALERT] Brute force from IP {ip}: {info['count']} failures "
              f"starting {info['first']}")
    for user, info in find_bursts(entries, "user").items():
        print(f"  [ALERT] Account under attack: user '{user}': {info['count']} failures "
              f"starting {info['first']}")
    if not alerts:
        print("  No brute-force bursts detected.")

    print(f"\n=== Password spraying (>= {SPRAY_USER_THRESHOLD} different users within {WINDOW_SECONDS}s) ===")
    spray = find_spraying(entries)
    for ip, info in spray.items():
        print(f"  [ALERT] IP {ip} tried users {', '.join(info['users'])}")
    if not spray:
        print("  No password spraying detected.")


if __name__ == "__main__":
    main()
