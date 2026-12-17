# Incident Summary: SSH password spraying, brute force and account takeover

> **Simulated incident.** This is based on the generated sample log
> `sample_incident_auth.log`. All users and IPs are made up. `203.0.113.45` and
> `198.51.100.23` come from ranges reserved for documentation.

**Severity:** High (the attacker logged in as `admin`)
**Host:** `web-01` (SSH service)
**Detected by:** LogSentry (rules: `password_spraying`, `brute_force_ip`, `brute_force_user`, plus the "successful login after flagged IP" check)

## What happened

An external address, `203.0.113.45`, guessed common usernames and then
repeatedly guessed the `admin` password until it got in. About 35 seconds
after logging in, the `admin` account ran a command that reads `/etc/shadow`,
the file that holds password hashes. That suggests the attacker was looking
for more credentials.

## Timeline (2026-12-12, server time)

| Time | Event | Evidence |
|---|---|---|
| 09:05 | Normal: `bob` mistypes his password twice, then logs in from his usual IP | 2 failures, 1 success, `192.168.1.20` (not flagged) |
| 09:12:00-09:12:25 | **Password spraying:** `203.0.113.45` tries 6 usernames (root, admin, test, ubuntu, oracle, postgres) | 6 failures in 25 s, flagged by two rules |
| 09:18 | A second external IP, `198.51.100.23`, tries `admin` twice | 2 failures, below the threshold, not flagged |
| 09:25:00-09:25:33 | **Brute force:** `203.0.113.45` hits `admin` 12 times | 12 failures in 33 s |
| 09:26:10 | **Attacker logs in** as `admin` from `203.0.113.45` | `Accepted password for admin` |
| 09:26:45 | `admin` runs `sudo cat /etc/shadow` | seen in the raw log, not parsed by LogSentry |

Totals for the whole log: 59 login events, 31 failed, 28 successful.
Of the failures, 18 came from `203.0.113.45`.

## Impact

- **Account compromised:** `admin` has sudo rights. Treat the server as compromised.
- **Credentials likely exposed:** the password hashes in `/etc/shadow` may be cracked offline.
- **Unknown:** what else the attacker did after 09:26. This log only covers login events.

## Response (do these first)

1. Block `203.0.113.45` at the firewall and end its active sessions.
2. Disable the `admin` account and reset its password; reset other local passwords.
3. Review `admin`'s activity after 09:26:10 (shell history, new users, cron jobs, SSH keys).
4. If persistence is found, rebuild the server from a known-good image.

## Recommendations (which defences would have helped)

1. **Account lockout / temporary bans:** lock an account or ban the source IP after 5 failures
   (for example 15 minutes with `fail2ban`). The 12-attempt burst would have stopped at 5.
2. **Rate limiting:** limit new SSH connections per IP (firewall rate limits or `MaxStartups`),
   which makes spraying and brute force far too slow to work.
3. **Turn off SSH password login:** set `PasswordAuthentication no` and use SSH keys.
   A guessed password then never works. Also set `PermitRootLogin no`.
4. **Multi-factor authentication** for any account with sudo rights.
5. **Reduce exposure:** put SSH behind a VPN or an IP allowlist so the internet cannot reach it.
6. **Alert on success after failures:** page someone when a login succeeds right after a flagged
   burst from the same IP. LogSentry's dashboard already surfaces this.
7. **Avoid obvious accounts:** rename or remove default-style accounts like `admin`, and
   enforce strong, unique passwords.

## Detection gap

`192.168.1.77` made 5 failed logins against `charlie` spread over about 48 minutes. The
2-minute rule correctly does **not** flag it (that is a feature), but a slow guessing
attack would slip through. A second rule with a longer window (for example 10 failures in
1 hour) would catch it.
