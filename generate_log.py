"""Generate FAKE authentication logs for LogSentry.
Creates two files, all users and IPs are made up (private 192.168.1.x range):
  sample_auth.log          - simple LogSentry format
  sample_syslog_auth.log   - Linux auth.log (syslog) format
  sample_incident_auth.log - auth.log format with a story: spray -> brute force -> login
Public-looking addresses use 203.0.113.x / 198.51.100.x, ranges reserved for documentation.
"""
import random
from datetime import datetime, timedelta

START = datetime(2026, 12, 12, 9, 0, 0)
USERS = ["alice", "bob", "charlie", "diana", "admin", "guest"]


# ------------------------------------------------------------------ simple
def make_simple():
    random.seed(42)
    lines, t = [], START

    def add(when, status, user, ip):
        lines.append((when, f"{when:%Y-%m-%d %H:%M:%S} {status} user={user} ip={ip}"))

    for _ in range(58):                                    # normal traffic
        t += timedelta(seconds=random.randint(5, 90))
        add(t, random.choices(["SUCCESS", "FAILED"], weights=[60, 40])[0],
            random.choice(USERS), f"192.168.1.{random.randint(10, 60)}")
    for _ in range(6):                                     # brute force
        t += timedelta(seconds=2)
        add(t, "FAILED", "admin", "192.168.1.99")
    for k in range(5):                                     # slow: NOT flagged
        add(START + timedelta(minutes=5 + 12 * k), "FAILED", "bob", "192.168.1.77")
    for k, u in enumerate(["alice", "bob", "charlie", "diana"]):   # spraying
        add(START + timedelta(minutes=30, seconds=5 * k), "FAILED", u, "192.168.1.88")

    lines.sort(key=lambda p: p[0])
    text = [l for _, l in lines]
    text.insert(10, "this line is garbage")
    text.insert(30, "2026-12-12 09:20:00 SUCCESS user=alice")   # missing IP
    text.insert(50, "")
    with open("sample_auth.log", "w") as f:
        f.write("\n".join(text) + "\n")
    print(f"Wrote {len(text)} lines to sample_auth.log")


# ------------------------------------------------------------------ syslog
def make_syslog():
    rng = random.Random(7)
    events, t = [], START

    def sysline(when, proc, text, pid=True):
        tag = f"{proc}[{rng.randint(1000, 30000)}]" if pid else proc
        events.append((when, f"{when:%b} {when.day:>2} {when:%H:%M:%S} demo-vm {tag}: {text}"))

    def ssh(when, result, user, ip, invalid=False):
        port = rng.randint(30000, 60000)
        who = f"invalid user {user}" if invalid else user
        if result == "Failed":
            sysline(when, "sshd", f"Failed password for {who} from {ip} port {port} ssh2")
        else:
            method = rng.choice(["password", "publickey"])
            sysline(when, "sshd", f"Accepted {method} for {user} from {ip} port {port} ssh2")

    for _ in range(45):                                    # normal traffic + noise
        t += timedelta(seconds=rng.randint(5, 90))
        ip = f"192.168.1.{rng.randint(10, 60)}"
        kind = rng.choices(["fail", "ok", "cron", "sudo", "closed"], weights=[22, 45, 15, 10, 8])[0]
        user = rng.choice(USERS)
        if kind == "fail":
            ssh(t, "Failed", user, ip)
        elif kind == "ok":
            ssh(t, "Accepted", user, ip)
        elif kind == "cron":
            sysline(t, "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
        elif kind == "sudo":
            sysline(t, "sudo", f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; "
                    "COMMAND=/usr/bin/apt update", pid=False)
        else:
            sysline(t, "sshd", f"Connection closed by authenticating user {user} {ip} port 40022 [preauth]")

    ssh(START + timedelta(minutes=3), "Accepted", "alice", "::1")        # IPv6 login
    for _ in range(7):                                                   # brute force
        t += timedelta(seconds=2)
        ssh(t, "Failed", "admin", "192.168.1.99", invalid=True)
    for k in range(5):                                                   # slow: NOT flagged
        ssh(START + timedelta(minutes=5 + 12 * k), "Failed", "bob", "192.168.1.77")
    for k, u in enumerate(["test", "guest", "oracle", "ubuntu"]):        # spraying
        ssh(START + timedelta(minutes=30, seconds=5 * k), "Failed", u, "192.168.1.88", invalid=True)

    events.sort(key=lambda p: p[0])
    text = [l for _, l in events]
    text.insert(8, "this is not a syslog line")
    text.insert(40, "")
    with open("sample_syslog_auth.log", "w") as f:
        f.write("\n".join(text) + "\n")
    print(f"Wrote {len(text)} lines to sample_syslog_auth.log")




# ------------------------------------------------------------------ incident
def make_incident():
    rng = random.Random(11)
    base = datetime(2026, 12, 12, 8, 55, 0)
    events = []
    staff = {"alice": "192.168.1.10", "bob": "192.168.1.20",
             "charlie": "192.168.1.30", "diana": "192.168.1.40"}

    def put(when, proc, text, pid=True):
        tag = f"{proc}[{rng.randint(1000, 30000)}]" if pid else proc
        events.append((when, f"{when:%b} {when.day:>2} {when:%H:%M:%S} web-01 {tag}: {text}"))

    def ssh(when, result, user, ip, invalid=False):
        who = f"invalid user {user}" if invalid else user
        word = "Failed" if result == "Failed" else "Accepted"
        method = "password"
        port = rng.randint(30000, 60000)
        put(when, "sshd", f"{word} {method} for {who} from {ip} port {port} ssh2")

    # 1) normal staff activity
    t = base
    for _ in range(40):
        t += timedelta(seconds=rng.randint(20, 150))
        user = rng.choice(list(staff))
        kind = rng.choices(["ok", "cron", "sudo", "typo"], weights=[65, 12, 12, 11])[0]
        if kind == "ok":
            ssh(t, "Accepted", user, staff[user])
        elif kind == "cron":
            put(t, "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
        elif kind == "sudo":
            put(t, "sudo", f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/apt update", pid=False)
        else:
            ssh(t, "Failed", user, staff[user])

    # 2) harmless: bob mistypes his password twice, then gets in
    d = datetime(2026, 12, 12, 9, 5, 0)
    ssh(d, "Failed", "bob", staff["bob"])
    ssh(d + timedelta(seconds=7), "Failed", "bob", staff["bob"])
    ssh(d + timedelta(seconds=15), "Accepted", "bob", staff["bob"])

    # 3) external attacker 1: password spraying common usernames
    sp = datetime(2026, 12, 12, 9, 12, 0)
    for k, u in enumerate(["root", "admin", "test", "ubuntu", "oracle", "postgres"]):
        ssh(sp + timedelta(seconds=5 * k), "Failed", u, "203.0.113.45", invalid=(u != "root" and u != "ubuntu"))

    # 4) a second external IP just pokes around (below threshold)
    for k in range(2):
        ssh(datetime(2026, 12, 12, 9, 18, 0) + timedelta(seconds=40 * k), "Failed", "admin", "198.51.100.23")

    # 5) same attacker returns: brute force against admin
    bf = datetime(2026, 12, 12, 9, 25, 0)
    for k in range(12):
        ssh(bf + timedelta(seconds=3 * k), "Failed", "admin", "203.0.113.45")

    # 6) ...and gets in
    ssh(datetime(2026, 12, 12, 9, 26, 10), "Accepted", "admin", "203.0.113.45")
    put(datetime(2026, 12, 12, 9, 26, 45), "sudo",
        "admin : TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow", pid=False)

    # 7) slow, low-volume guessing from inside: 5 failures over an hour (not flagged)
    for k in range(5):
        ssh(datetime(2026, 12, 12, 9, 0, 0) + timedelta(minutes=12 * k + 3), "Failed", "charlie", "192.168.1.77")

    events.sort(key=lambda p: p[0])
    text = [l for _, l in events]
    text.insert(12, "this is not a syslog line")
    with open("sample_incident_auth.log", "w") as f:
        f.write("\n".join(text) + "\n")
    print(f"Wrote {len(text)} lines to sample_incident_auth.log")


make_simple()
make_syslog()
make_incident()
