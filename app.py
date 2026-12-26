"""Streamlit dashboard for authentication-log triage."""

from __future__ import annotations

import ipaddress

import pandas as pd
import streamlit as st

from logsentry import LogEvent, analyze_events, parse_log_line


def _ip_scope(value: str) -> str:
    """Classify an IP for display without failing on unexpected values."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "Unknown"

    private_networks = (
        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        if address.version == 4
        else ("fc00::/7",)
    )
    if any(address in ipaddress.ip_network(network) for network in private_networks):
        return "Private"
    if address.is_global:
        return "Public"
    return "Special / reserved"


def _scope_style(scope: str) -> str:
    colors = {
        "Private": "background-color: #ede9fe; color: #5b21b6",
        "Public": "background-color: #dcfce7; color: #166534",
        "Special / reserved": "background-color: #fef3c7; color: #92400e",
        "Unknown": "background-color: #e5e7eb; color: #374151",
    }
    return colors.get(scope, colors["Unknown"])


def _parse_uploaded_logs(uploaded_files) -> tuple[list[LogEvent], int]:
    events = []
    malformed = 0
    for uploaded_file in uploaded_files:
        text = uploaded_file.getvalue().decode()
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            event = parse_log_line(line)
            if event is None:
                malformed += 1
            else:
                events.append(event)
    return events, malformed


def main() -> None:
    st.set_page_config(page_title="LogSentry Dashboard", layout="wide")
    st.title("LogSentry")
    st.caption("Authentication activity and brute-force indicators")

    uploaded_files = st.file_uploader(
        "Upload authentication logs",
        type=["log", "txt"],
        accept_multiple_files=True,
        help="Supports LogSentry sample records and Linux OpenSSH auth.log lines.",
    )

    if not uploaded_files:
        st.info("Upload one or more authentication logs to view the dashboard.")
        return

    events, malformed = _parse_uploaded_logs(uploaded_files)
    report = analyze_events(events)
    summary = report["summary"]

    if malformed:
        st.warning(f"Skipped {malformed} non-empty malformed log line(s).")

    total_logins, failed_logins, alert_count = st.columns(3)
    total_logins.metric("Total logins", summary["total_events"])
    failed_logins.metric("Failed logins", summary["failed_events"])
    alert_count.metric("Alerts", len(report["alerts"]))

    st.subheader("Failed logins per minute")
    failed_events = [event for event in events if event.status == "failed"]
    if failed_events:
        failures_by_minute = (
            pd.DataFrame(
                {
                    "timestamp": pd.to_datetime(
                        [event.timestamp for event in failed_events]
                    )
                }
            )
            .set_index("timestamp")
            .resample("min")
            .size()
            .rename("Failed logins")
        )
        st.bar_chart(failures_by_minute)
    else:
        st.info("No failed logins were found in the uploaded logs.")

    st.subheader("Flagged IPs and alerts")
    if report["alerts"]:
        alerts = pd.DataFrame(report["alerts"])
        alerts.insert(2, "ip_scope", alerts["ip"].map(_ip_scope))
        alerts = alerts.rename(
            columns={
                "ip": "IP address",
                "ip_scope": "IP scope",
                "time": "Alert window",
                "user": "Usernames",
                "count": "Failed attempts",
                "rule_name": "Rule",
            }
        )
        styled_alerts = alerts.style.apply(
            lambda column: column.map(_scope_style), subset=["IP scope"]
        )
        st.dataframe(styled_alerts, hide_index=True, use_container_width=True)
    else:
        st.info("No IPs met the brute-force alert threshold.")


if __name__ == "__main__":
    main()
