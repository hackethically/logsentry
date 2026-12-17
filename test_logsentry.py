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


# ======================= Week 3 tests =======================
import csv
import json

import pytest

from logsentry import (LogError, build_alerts, csv_safe, export_alerts,
                       parse_auth_line, read_log, get_parser, main)
from anonymize_log import anonymize

FAIL = "Dec 12 09:15:32 demo-vm sshd[1234]: Failed password for bob from 192.168.1.5 port 51234 ssh2"


def test_auth_failed_valid_user():
    e = parse_auth_line(FAIL, 2026)
    assert (e["status"], e["user"], e["ip"]) == ("FAILED", "bob", "192.168.1.5")
    assert e["time"] == datetime(2026, 12, 12, 9, 15, 32)


def test_auth_invalid_user_gets_the_real_username():
    line = "Dec 12 09:15:32 vm sshd[1]: Failed password for invalid user admin from 10.0.0.9 port 22 ssh2"
    assert parse_auth_line(line, 2026)["user"] == "admin"


def test_auth_accepted_publickey_and_single_digit_day():
    line = "Dec  5 08:01:02 vm sshd[1]: Accepted publickey for alice from 192.168.1.7 port 22 ssh2"
    e = parse_auth_line(line, 2026)
    assert e["status"] == "SUCCESS" and e["time"].day == 5


def test_auth_ipv6_address():
    line = "Dec 12 09:15:32 vm sshd[1]: Accepted password for alice from ::1 port 22 ssh2"
    assert parse_auth_line(line, 2026)["ip"] == "::1"


def test_auth_ignores_other_programs_and_garbage():
    assert parse_auth_line("Dec 12 09:15:32 vm CRON[1]: session opened for user root", 2026) is None
    assert parse_auth_line("complete nonsense", 2026) is None


def test_auth_impossible_date_is_rejected():
    line = "Feb 30 09:15:32 vm sshd[1]: Failed password for bob from 10.0.0.1 port 22 ssh2"
    assert parse_auth_line(line, 2026) is None


def test_read_log_missing_file_gives_clear_error(tmp_path):
    with pytest.raises(LogError, match="not found"):
        read_log(str(tmp_path / "nope.log"), parse_line)


def test_read_log_empty_file(tmp_path):
    p = tmp_path / "empty.log"
    p.write_text("")
    with pytest.raises(LogError, match="empty"):
        read_log(str(p), parse_line)


def test_read_log_folder_instead_of_file(tmp_path):
    with pytest.raises(LogError, match="folder"):
        read_log(str(tmp_path), parse_line)


def test_read_log_wrong_format_suggests_format(tmp_path):
    p = tmp_path / "x.log"
    p.write_text(FAIL + "\n")
    with pytest.raises(LogError, match="--format"):
        read_log(str(p), parse_line, "simple")      # auth line read as simple


def test_read_log_binary_junk_does_not_crash(tmp_path):
    p = tmp_path / "junk.log"
    p.write_bytes(b"\xff\xfe\x00\x01garbage\n\x80\x81\n")
    with pytest.raises(LogError):
        read_log(str(p), parse_line)


def test_read_log_counts_malformed_and_ignored(tmp_path):
    p = tmp_path / "a.log"
    p.write_text(FAIL + "\n"
                 "Dec 12 09:16:00 vm CRON[1]: session opened\n"
                 "garbage\n")
    entries, stats = read_log(str(p), get_parser("auth", 2026), "auth")
    assert len(entries) == 1 and stats["ignored"] == 1 and stats["malformed"] == 1


def test_export_writes_csv_and_json(tmp_path):
    entries = [make(s * 10) for s in range(5)]
    alerts = build_alerts(entries)
    assert alerts and alerts[0]["rule"] in ("brute_force_ip", "brute_force_user")
    csv_path, json_path = export_alerts(alerts, str(tmp_path))
    rows = list(csv.DictReader(open(csv_path, newline="")))
    assert set(rows[0]) == {"time", "ip", "user", "count", "rule"}
    assert json.load(open(json_path)) == alerts


def test_export_with_no_alerts_still_writes_files(tmp_path):
    csv_path, json_path = export_alerts([], str(tmp_path))
    assert open(csv_path).read().startswith("time,ip,user,count,rule")
    assert json.load(open(json_path)) == []


def test_csv_formula_injection_is_neutralised():
    assert csv_safe("=cmd|' /C calc'!A0").startswith("'")
    assert csv_safe("alice") == "alice"
    assert csv_safe(5) == "5"


def test_main_missing_file_exits_cleanly(capsys):
    assert main(["does_not_exist.log"]) == 1
    assert "not found" in capsys.readouterr().err


def test_anonymizer_removes_real_names_and_ips():
    real = ["Dec 12 09:00:00 gunjan-laptop sshd[77]: Failed password for invalid user gunjan from 49.36.10.20 port 4000 ssh2",
            "Dec 12 09:00:05 gunjan-laptop sshd[77]: Accepted publickey for priya from 2401:4900::1 port 22 ssh2",
            "Dec 12 09:00:09 gunjan-laptop sudo: gunjan : COMMAND=/bin/ls"]
    out = "\n".join(anonymize(real))
    for secret in ("gunjan", "priya", "49.36.10.20", "2401:4900", "laptop"):
        assert secret not in out
    assert out.count("\n") == 1          # sudo line dropped, 2 ssh lines kept


# ======================= Week 4 tests =======================
from logsentry import (alerts_to_csv_text, analyse_lines, detect_format, ip_scope,
                       suspicious_successes)


def test_ip_scope_private_and_public():
    assert ip_scope("192.168.1.5") == "private"
    assert ip_scope("10.1.2.3") == "private"
    assert ip_scope("172.16.0.9") == "private"
    assert ip_scope("::1") == "private"
    assert ip_scope("203.0.113.45") == "public"
    assert ip_scope("8.8.8.8") == "public"
    assert ip_scope("172.32.0.1") == "public"          # just outside 172.16.0.0/12
    assert ip_scope("999.1.1.1") == "unknown"


def test_detect_format():
    simple = ["2026-12-12 09:00:41 FAILED user=bob ip=192.168.1.23"]
    auth = [FAIL]
    assert detect_format(simple, 2026) == "simple"
    assert detect_format(auth, 2026) == "auth"
    assert detect_format(["hello", "world"], 2026) is None


def test_analyse_lines_works_on_uploaded_text():
    text = (FAIL + "\ngarbage\n").splitlines()          # what the dashboard passes in
    entries, stats = analyse_lines(text, get_parser("auth", 2026), "auth", label="upload.log")
    assert len(entries) == 1 and stats["malformed"] == 1


def test_analyse_lines_empty_upload_message_names_the_file():
    with pytest.raises(LogError, match="upload.log"):
        analyse_lines([], parse_line, "simple", label="upload.log")


def test_build_alerts_respects_custom_settings():
    entries = [make(s * 10) for s in range(3)]
    assert build_alerts(entries) == []                              # 3 < default 5
    assert build_alerts(entries, threshold=3, window_seconds=60)    # flagged with 3


def test_suspicious_success_after_attack_is_found():
    attack = [make(s, ip="203.0.113.9") for s in (0, 2, 4, 6, 8)]
    login = make(30, status="SUCCESS", ip="203.0.113.9")
    before = make(-60, status="SUCCESS", ip="203.0.113.9")          # earlier login: not suspicious
    other = make(30, status="SUCCESS", ip="192.168.1.5")
    entries = attack + [login, before, other]
    hits = suspicious_successes(entries, build_alerts(entries))
    assert [h["ip"] for h in hits] == ["203.0.113.9"]
    assert hits[0]["time"] == login["timestamp"]


def test_no_success_hit_when_attacker_never_gets_in():
    entries = [make(s) for s in (0, 2, 4, 6, 8)]
    assert suspicious_successes(entries, build_alerts(entries)) == []


def test_alerts_to_csv_text_has_header_and_is_safe():
    text = alerts_to_csv_text([{"time": "t", "ip": "1.1.1.1", "user": "=evil()", "count": 5, "rule": "r"}])
    assert text.splitlines()[0] == "time,ip,user,count,rule"
    assert "'=evil()" in text


def test_dashboard_runs_with_sample_log():
    pytest.importorskip("streamlit")
    pytest.importorskip("pandas")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file("app.py", default_timeout=30).run()
    assert not at.exception
    at.checkbox[0].check().run()                      # "use the built-in sample log"
    assert not at.exception
    values = {m.label: m.value for m in at.metric}
    assert values["Alerts"] == "3"
    assert values["Failed logins"] == "31"
    assert any("compromised" in e.value for e in at.error)   # attacker got in
