"""LogSentry dashboard.   Run with:  streamlit run app.py"""
import json
import os
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st

import logsentry as ls

SAMPLE_FILE = "sample_incident_auth.log"
SAMPLE_YEAR = 2026
SCOPE_COLORS = alt.Scale(domain=["private", "public", "unknown"],
                         range=["#4C78A8", "#E45756", "#9D9D9D"])

st.set_page_config(page_title="LogSentry Dashboard", page_icon="🛡️", layout="wide")
st.title("🛡️ LogSentry Dashboard")
st.caption("Turn raw authentication logs into alerts and decisions.")

# ---------------- sidebar: settings + ethics ----------------
with st.sidebar:
    st.header("Settings")
    fmt_choice = st.selectbox("Log format", ["Auto-detect", "simple", "auth"],
                              help="simple = LogSentry sample format, auth = Linux auth.log")
    year = st.number_input("Year (auth.log lines have no year)", 2000, 2100,
                           datetime.now().year)
    threshold = st.slider("Failures to flag", 2, 20, ls.FAIL_THRESHOLD)
    window = st.slider("Time window (seconds)", 30, 3600, ls.WINDOW_SECONDS, step=30)
    spray = st.slider("Usernames to flag spraying", 2, 10, ls.SPRAY_USER_THRESHOLD)
    st.divider()
    st.warning("Only analyse logs from systems you own or have written permission "
               "to use. Don't upload real personal data to a shared or hosted copy "
               "of this app.")

# ---------------- load the log ----------------
uploaded = st.file_uploader("Upload an authentication log", type=["log", "txt"])
use_sample = st.checkbox("…or use the built-in sample incident log")

if uploaded is not None:
    name = uploaded.name
    lines = uploaded.getvalue().decode("utf-8", errors="replace").splitlines()
    log_year = int(year)
elif use_sample:
    name = SAMPLE_FILE
    log_year = SAMPLE_YEAR
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), SAMPLE_FILE),
                  encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        st.error(f"Sample file '{SAMPLE_FILE}' not found. Run `python generate_log.py` first.")
        st.stop()
else:
    st.info("Upload a log file to begin, or tick the sample log above.")
    st.stop()

fmt = ls.detect_format(lines, log_year) if fmt_choice == "Auto-detect" else fmt_choice
if fmt is None:
    st.error("Could not recognise this log format. Choose a format in the sidebar.")
    st.stop()

try:
    entries, stats = ls.analyse_lines(lines, ls.get_parser(fmt, log_year), fmt, label=name)
except ls.LogError as e:
    st.error(f"Error: {e}")
    st.stop()

alerts = ls.build_alerts(entries, threshold, window, spray)
successes = sum(1 for e in entries if e["status"] == "SUCCESS")
failures = len(entries) - successes

# ---------------- summary numbers ----------------
st.subheader(f"{name}  ·  format: {fmt}")
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Lines read", stats["total"])
c2.metric("Login events", len(entries))
c3.metric("Successful logins", successes)
c4.metric("Failed logins", failures)
c5.metric("Alerts", len(alerts))
skipped = f"{stats['malformed']} malformed line(s) skipped"
if fmt == "auth":
    skipped += f", {stats['ignored']} non-login line(s) ignored"
st.caption(skipped)

# ---------------- failed logins over time ----------------
st.subheader("Failed logins over time")
fails = pd.DataFrame([{"time": e["time"], "ip": e["ip"], "user": e["user"],
                       "scope": ls.ip_scope(e["ip"])}
                      for e in entries if e["status"] == "FAILED"])
if fails.empty:
    st.info("No failed logins in this log.")
else:
    fails["minute"] = fails["time"].dt.floor("min")
    per_minute = fails.groupby(["minute", "scope"]).size().reset_index(name="failures")
    chart = (alt.Chart(per_minute).mark_bar()
             .encode(x=alt.X("minute:T", title="Time (per minute)"),
                     y=alt.Y("failures:Q", title="Failed logins"),
                     color=alt.Color("scope:N", scale=SCOPE_COLORS, title="IP range"),
                     tooltip=["minute:T", "scope:N", "failures:Q"]))
    st.altair_chart(chart, width="stretch")
    st.caption("Blue = private (internal) IPs, red = public (external) IPs.")

# ---------------- alerts ----------------
st.subheader("Alerts")
if alerts:
    st.dataframe(pd.DataFrame(alerts), hide_index=True)
    d1, d2, _ = st.columns([1, 1, 4])
    d1.download_button("Download alerts.csv", ls.alerts_to_csv_text(alerts),
                       "alerts.csv", "text/csv")
    d2.download_button("Download alerts.json", json.dumps(alerts, indent=2),
                       "alerts.json", "application/json")
else:
    st.success("No alerts - nothing suspicious found with the current settings.")

# ---------------- did the attacker get in? ----------------
hits = ls.suspicious_successes(entries, alerts)
if hits:
    st.error(f"⚠️ {len(hits)} successful login(s) from an IP AFTER it was flagged. "
             "Treat these accounts as compromised until proven otherwise.")
    st.dataframe(pd.DataFrame(hits), hide_index=True)

# ---------------- top IPs ----------------
st.subheader("Top IPs by failed logins")
flagged_ips = {a["ip"] for a in alerts if a["rule"] != "brute_force_user"}
top = pd.DataFrame([{"ip": ip, "scope": ls.ip_scope(ip), "failures": n, "flagged": ip in flagged_ips}
                    for ip, n in ls.count_failures(entries, "ip").most_common(10)])
if not top.empty:
    left, right = st.columns([3, 2])
    bars = (alt.Chart(top).mark_bar()
            .encode(y=alt.Y("ip:N", sort="-x", title=None),
                    x=alt.X("failures:Q", title="Failed logins"),
                    color=alt.Color("scope:N", scale=SCOPE_COLORS, title="IP range"),
                    tooltip=["ip:N", "scope:N", "failures:Q", "flagged:N"]))
    left.altair_chart(bars, width="stretch")
    right.dataframe(top, hide_index=True)
