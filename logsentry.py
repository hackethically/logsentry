"""LogSentry - Week 1: authentication log parser."""
import argparse
import re

# Named groups let us pull out each field by name.
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<status>SUCCESS|FAILED) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


def parse_line(line):
    """Return a dict for a valid line, or None if it doesn't match."""
    match = LOG_PATTERN.match(line.strip())
    if match is None:
        return None
    return match.groupdict()


def parse_file(path):
    """Read the file line by line. Return (entries, malformed_count)."""
    entries = []
    malformed = 0
    with open(path, "r") as f:
        for line in f:
            entry = parse_line(line)
            if entry:
                entries.append(entry)
            else:
                malformed += 1
    return entries, malformed


def main():
    parser = argparse.ArgumentParser(description="Parse an authentication log.")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    args = parser.parse_args()

    try:
        entries, malformed = parse_file(args.logfile)
    except FileNotFoundError:
        print(f"Error: file '{args.logfile}' not found.")
        return

    for e in entries:
        print(f"{e['timestamp']} | {e['user']:<8} | {e['ip']:<14} | {e['status']}")

    success = sum(1 for e in entries if e["status"] == "SUCCESS")
    failed = sum(1 for e in entries if e["status"] == "FAILED")

    print("\n=== Summary ===")
    print(f"Total lines read   : {len(entries) + malformed}")
    print(f"Valid lines parsed : {len(entries)}")
    print(f"Successful logins  : {success}")
    print(f"Failed logins      : {failed}")
    print(f"Malformed (skipped): {malformed}")


if __name__ == "__main__":
    main()
