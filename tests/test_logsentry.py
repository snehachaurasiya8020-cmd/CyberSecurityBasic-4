from datetime import datetime, timedelta
import json
from pathlib import Path

from logsentry import (
    LogEvent,
    analyze_events,
    main,
    parse_log_files,
    parse_log_line,
    render_markdown_report,
)


def test_week_one_key_value_parse_normalizes_schema():
    event = parse_log_line(
        "2026-12-26T10:00:00 user=alice ip=192.0.2.1 status=FAILED"
    )
    assert event == LogEvent(
        "2026-12-26T10:00:00",
        "alice",
        "192.0.2.1",
        "failed",
        "key_value",
    )


def test_openssh_failed_and_accepted_lines_are_normalized():
    failed = parse_log_line(
        "Dec 26 10:00:00 host sshd[1]: Failed password for invalid user bob "
        "from 192.0.2.10 port 22 ssh2",
        year=2026,
    )
    accepted = parse_log_line(
        "Dec 26 10:01:00 host sshd[2]: Accepted password for alice "
        "from 192.0.2.11 port 22 ssh2",
        year=2026,
    )
    assert failed is not None and failed.status == "failed" and failed.user == "bob"
    assert failed.format == "openssh" and failed.ip == "192.0.2.10"
    assert accepted is not None and accepted.status == "accepted"


def test_malformed_lines_are_skipped_and_counted(tmp_path: Path):
    log = tmp_path / "malformed.log"
    log.write_text(
        "not a valid authentication record\n"
        "2026-13-99T10:00:00 user=a ip=192.0.2.1 status=failed\n"
        "2026-12-26T10:00:00 user=a ip=192.0.2.1 status=failed\n",
        encoding="utf-8",
    )
    events, malformed = parse_log_files([log])
    assert len(events) == 1
    assert malformed == 2


def test_sliding_window_detection_and_top_five_regression():
    start = datetime(2026, 1, 1, 12)
    events = [
        LogEvent((start + timedelta(seconds=index * 30)).isoformat(), "root",
                 "192.0.2.1", "failed", "key_value")
        for index in range(5)
    ]
    events.extend(
        LogEvent(start.isoformat(), "root", f"192.0.2.{index}", "failed", "key_value")
        for index in range(2, 8)
    )
    report = analyze_events(events, window_minutes=5, threshold=5)
    assert report["flagged_ips"][0]["ip"] == "192.0.2.1"
    assert report["flagged_ips"][0]["window_failure_count"] == 5
    assert len(report["top_failed_ips"]) == 5
    assert report["top_failed_ips"][0] == {"ip": "192.0.2.1", "failure_count": 5}


def test_failures_outside_window_do_not_trigger_alert():
    event_times = ["2026-01-01T00:00:00", "2026-01-01T00:10:00"]
    events = [
        LogEvent(timestamp, "root", "192.0.2.10", "failed", "openssh")
        for timestamp in event_times
    ]
    assert analyze_events(events, window_minutes=5, threshold=2)["flagged_ips"] == []


def test_json_and_markdown_report_exports(tmp_path: Path):
    log = tmp_path / "auth.log"
    log.write_text(
        "".join(
            f"2026-12-26T10:00:0{index} user=root ip=203.0.113.8 status=failed\n"
            for index in range(5)
        ),
        encoding="utf-8",
    )
    json_path = tmp_path / "report.json"
    markdown_path = tmp_path / "report.md"
    result = main(
        [
            "--input", str(log), "--threshold", "5",
            "--json-report", str(json_path), "--markdown-report", str(markdown_path),
        ]
    )
    report = json.loads(json_path.read_text(encoding="utf-8"))
    markdown = markdown_path.read_text(encoding="utf-8")
    assert result == 0
    assert report["flagged_ips"][0]["ip"] == "203.0.113.8"
    assert report["flagged_ips"][0]["window_failure_count"] == 5
    assert "Risk:" in markdown and "Recommended fix:" in markdown
    assert "2026-12-26T10:00:00" in markdown


def test_report_includes_no_alert_summary():
    report = analyze_events(
        [LogEvent("2026-01-01T00:00:00", "alice", "192.0.2.1", "accepted", "openssh")]
    )
    assert "No IPs met the alert threshold." in render_markdown_report(report)
    assert report["summary"]["failed_events"] == 0
