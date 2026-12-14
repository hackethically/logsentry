from datetime import datetime, timedelta

import logsentry
from logsentry import find_bursts, find_spraying, count_failures, parse_line

BASE = datetime(2026, 12, 12, 10, 0, 0)


def make(seconds, status="FAILED", user="admin", ip="10.0.0.1"):
    """Build one parsed entry, `seconds` after BASE."""
    t = BASE + timedelta(seconds=seconds)
    return {"time": t, "timestamp": t.strftime(logsentry.TIME_FORMAT),
            "status": status, "user": user, "ip": ip}


def test_burst_is_flagged():
    entries = [make(s) for s in (0, 10, 20, 30, 40)]       # 5 in 40s
    assert "10.0.0.1" in find_bursts(entries, "ip", 5, 120)


def test_failures_spread_over_an_hour_not_flagged():
    entries = [make(s * 720) for s in range(5)]            # every 12 minutes
    assert find_bursts(entries, "ip", 5, 120) == {}


def test_below_threshold_not_flagged():
    entries = [make(s) for s in (0, 5, 10, 15)]            # only 4
    assert find_bursts(entries, "ip", 5, 120) == {}


def test_exactly_on_window_edge_is_flagged():
    entries = [make(s) for s in (0, 30, 60, 90, 120)]      # 120s apart exactly
    assert "10.0.0.1" in find_bursts(entries, "ip", 5, 120)


def test_just_outside_window_not_flagged():
    entries = [make(s) for s in (0, 30, 60, 90, 121)]
    assert find_bursts(entries, "ip", 5, 120) == {}


def test_successful_logins_are_ignored():
    entries = [make(s, status="SUCCESS") for s in (0, 5, 10, 15, 20)]
    assert find_bursts(entries, "ip", 5, 120) == {}


def test_unsorted_input_still_works():
    entries = [make(s) for s in (40, 0, 30, 10, 20)]
    assert "10.0.0.1" in find_bursts(entries, "ip", 5, 120)


def test_different_ips_are_counted_separately():
    entries = [make(s, ip=f"10.0.0.{s}") for s in range(5)]  # 1 failure each
    assert find_bursts(entries, "ip", 5, 120) == {}


def test_threshold_and_window_are_configurable():
    entries = [make(s) for s in (0, 10, 20)]
    assert find_bursts(entries, "ip", 3, 60)               # flagged with 3
    assert not find_bursts(entries, "ip", 4, 60)           # not with 4


def test_count_failures_per_ip():
    entries = [make(0), make(5), make(10, ip="10.0.0.2")]
    assert count_failures(entries, "ip")["10.0.0.1"] == 2


def test_password_spraying_flagged():
    users = ["a", "b", "c", "d"]
    entries = [make(i * 5, user=u, ip="10.0.0.9") for i, u in enumerate(users)]
    assert "10.0.0.9" in find_spraying(entries, 4, 120)


def test_one_user_many_times_is_not_spraying():
    entries = [make(i * 5, user="admin", ip="10.0.0.9") for i in range(6)]
    assert find_spraying(entries, 4, 120) == {}


def test_parse_line_gives_datetime_and_rejects_bad_dates():
    good = parse_line("2026-12-12 09:00:00 FAILED user=bob ip=192.168.1.5")
    assert good["time"] == datetime(2026, 12, 12, 9, 0, 0)
    assert parse_line("2026-13-45 09:00:00 FAILED user=bob ip=192.168.1.5") is None
