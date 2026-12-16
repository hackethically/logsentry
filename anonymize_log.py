"""Make a SAFE copy of a real auth.log before you commit anything to GitHub.

Usage:  python anonymize_log.py real_auth.log safe_auth.log

How it stays safe: it keeps ONLY sshd 'Failed/Accepted' lines (the only ones
LogSentry uses) and rebuilds each one from scratch with a fake hostname, fake
usernames, fake IPs and a fake port. Everything else is dropped.
Generic names (root, admin, ubuntu...) are kept because they are not personal.
STILL open the output and read it before committing. Timestamps are unchanged.
"""
import sys
from logsentry import SYSLOG_PREFIX, SSH_RESULT

GENERIC_USERS = {"root", "admin", "administrator", "test", "guest", "user", "ubuntu",
                 "pi", "oracle", "postgres", "mysql", "ftp"}


def anonymize(lines):
    ip_map, user_map, out = {}, {}, []

    def fake_ip(real):
        if real not in ip_map:
            n = len(ip_map)
            ip_map[real] = f"192.168.{n // 240 + 1}.{n % 240 + 10}"
        return ip_map[real]

    def fake_user(real):
        if real in GENERIC_USERS:
            return real
        if real not in user_map:
            user_map[real] = f"user{len(user_map) + 1}"
        return user_map[real]

    for line in lines:
        m = SYSLOG_PREFIX.match(line.strip())
        if not m or not m["proc"].startswith("sshd"):
            continue
        r = SSH_RESULT.match(m["msg"])
        if not r:
            continue
        invalid = "invalid user " if "for invalid user" in m["msg"] else ""
        out.append(f"{m['month']} {int(m['day']):>2} {m['clock']} demo-vm sshd[1000]: "
                   f"{r['result']} {r['method']} for {invalid}{fake_user(r['user'])} "
                   f"from {fake_ip(r['ip'])} port 50000 ssh2")
    return out


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python anonymize_log.py real_auth.log safe_auth.log")
    with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
        safe = anonymize(f)
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write("\n".join(safe) + "\n")
    print(f"Wrote {len(safe)} anonymised login lines to {sys.argv[2]}. Check it before committing!")
