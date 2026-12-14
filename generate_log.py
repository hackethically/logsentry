"""Generate a fake authentication log for LogSentry.
All users and IPs are made up (private 192.168.1.x range)."""
import random
from datetime import datetime, timedelta

random.seed(42)  # same output every run

users = ["alice", "bob", "charlie", "diana", "admin", "guest"]
start = datetime(2026, 12, 12, 9, 0, 0)
lines = []   # list of (datetime, text) so we can sort by time at the end
t = start


def add(when, status, user, ip):
    lines.append((when, f"{when:%Y-%m-%d %H:%M:%S} {status} user={user} ip={ip}"))


# 1) Normal background traffic
for i in range(58):
    t += timedelta(seconds=random.randint(5, 90))
    add(t, random.choices(["SUCCESS", "FAILED"], weights=[60, 40])[0],
        random.choice(users), f"192.168.1.{random.randint(10, 60)}")

# 2) Brute force: 6 failures in 12 seconds from one IP (SHOULD be flagged)
for _ in range(6):
    t += timedelta(seconds=2)
    add(t, "FAILED", "admin", "192.168.1.99")

# 3) Slow attempts: 5 failures spread over an hour (should NOT be flagged)
for k in range(5):
    add(start + timedelta(minutes=5 + 12 * k), "FAILED", "bob", "192.168.1.77")

# 4) Password spraying: 4 different users, 1 failure each, from one IP
for k, u in enumerate(["alice", "bob", "charlie", "diana"]):
    add(start + timedelta(minutes=30, seconds=5 * k), "FAILED", u, "192.168.1.88")

lines.sort(key=lambda pair: pair[0])
text = [line for _, line in lines]

# 5) Malformed lines to test error handling
text.insert(10, "this line is garbage")
text.insert(30, "2026-12-12 09:20:00 SUCCESS user=alice")   # missing IP
text.insert(50, "")                                          # empty line

with open("sample_auth.log", "w") as f:
    f.write("\n".join(text) + "\n")

print(f"Wrote {len(text)} lines to sample_auth.log")
