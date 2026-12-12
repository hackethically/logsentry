"""Generate a fake authentication log for LogSentry.
All users and IPs are made up (private 192.168.1.x range)."""
import random
from datetime import datetime, timedelta

random.seed(42)  # same output every run

users = ["alice", "bob", "charlie", "diana", "admin", "guest"]
start = datetime(2026, 12, 12, 9, 0, 0)
lines = []
t = start

for i in range(58):
    t += timedelta(seconds=random.randint(5, 90))
    user = random.choice(users)
    ip = f"192.168.1.{random.randint(10, 60)}"
    status = random.choices(["SUCCESS", "FAILED"], weights=[60, 40])[0]
    lines.append(f"{t:%Y-%m-%d %H:%M:%S} {status} user={user} ip={ip}")

# A burst of failures from one IP (useful for brute-force detection later)
for _ in range(6):
    t += timedelta(seconds=2)
    lines.append(f"{t:%Y-%m-%d %H:%M:%S} FAILED user=admin ip=192.168.1.99")

# Deliberately malformed lines to test error handling
lines.insert(10, "this line is garbage")
lines.insert(30, "2026-12-12 09:20:00 SUCCESS user=alice")   # missing IP
lines.insert(50, "")                                          # empty line

with open("sample_auth.log", "w") as f:
    f.write("\n".join(lines) + "\n")

print(f"Wrote {len(lines)} lines to sample_auth.log")
