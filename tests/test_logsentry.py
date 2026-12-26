import csv
from datetime import datetime, timedelta
import json
from pathlib import Path

from logsentry import (
    ALERT_FIELDS,
    LogEvent,
    analyze_events,
    main,
    parse_log_files,
    parse_log_line,
)


def test_week_one_sample_format_normalizes_common_schema():
    event = parse_log_line(
        "2026-12-26T10:00:00 user=demo-user ip=192.0.2.1 status=FAILED"
    )
    assert event == LogEvent(
        "2026-12-26T10:00:00", "demo-user", "192.0.2.1", "failed", "sample"
    )


def test_authlog_failed_and_accepted_lines_normalize_common_schema():
    failed = parse_log_line(
        "Dec 26 10:00:00 demo-host sshd[1]: Failed password for invalid user "
        "demo-guest from 10.0.0.10 port 22 ssh2",
        year=2026,
        format="authlog",
    )
    accepted = parse_log_line(
        "Dec 26 10:01:00 demo-host sshd[2]: Accepted password for demo-user "
        "from 192.168.1.11 port 22 ssh2",
        year=2026,
        format="auto",
    )
    assert failed == LogEvent(
        "2026-12-26T10:00:00", "demo-guest", "10.0.0.10", "failed", "authlog"
    )
    assert accepted is not None
    assert accepted.status == "accepted"
    assert accepted.format == "authlog"


def test_format_option_only_parses_selected_format():
    sample_line = "2026-12-26T10:00:00 user=demo ip=192.0.2.1 status=failed"
    authlog_line = (
        "Dec 26 10:00:00 host sshd[1]: Failed password for demo "
        "from 192.0.2.2 port 22 ssh2"
    )
    assert parse_log_line(sample_line, format="authlog") is None
    assert parse_log_line(authlog_line, year=2026, format="sample") is None
    assert parse_log_line(authlog_line, year=2026, format="auto") is not None


def test_malformed_lines_and_invalid_ips_are_skipped(tmp_path: Path):
    log = tmp_path / "malformed.log"
    log.write_text(
        "not a valid authentication record\n"
        "2026-13-99T10:00:00 user=demo ip=192.0.2.1 status=failed\n"
        "2026-12-26T10:00:00 user=demo ip=not-an-ip status=failed\n"
        "2026-12-26T10:00:01 user=demo ip=192.0.2.1 status=failed\n",
        encoding="utf-8",
    )
    events, malformed = parse_log_files([log])
    assert len(events) == 1
    assert malformed == 3


def test_empty_file_is_successfully_processed(tmp_path: Path, capsys):
    empty_log = tmp_path / "empty.log"
    empty_log.write_text("", encoding="utf-8")
    csv_path = tmp_path / "empty.csv"
    json_path = tmp_path / "empty.json"
    result = main(
        [
            "--input", str(empty_log),
            "--csv-report", str(csv_path),
            "--json-report", str(json_path),
        ]
    )
    output = capsys.readouterr().out
    assert result == 0
    assert "No parseable log records found" in output
    assert list(csv.DictReader(csv_path.open(encoding="utf-8"))) == []
    assert json.loads(json_path.read_text(encoding="utf-8")) == []


def test_missing_input_has_friendly_message_without_traceback(tmp_path: Path, capsys):
    result = main(["--input", str(tmp_path / "missing.log")])
    captured = capsys.readouterr()
    assert result == 2
    assert "input file not found" in captured.err
    assert "Traceback" not in captured.err


def test_sliding_window_and_top_five_week_two_regression():
    start = datetime(2026, 1, 1, 12)
    events = [
        LogEvent(
            (start + timedelta(seconds=index * 30)).isoformat(),
            "demo-root",
            "192.0.2.1",
            "failed",
            "sample",
        )
        for index in range(5)
    ]
    events.extend(
        LogEvent(start.isoformat(), "demo-root", f"192.0.2.{index}", "failed", "sample")
        for index in range(2, 8)
    )
    report = analyze_events(events, window_minutes=5, threshold=5)
    assert report["flagged_ips"][0]["ip"] == "192.0.2.1"
    assert report["flagged_ips"][0]["window_failure_count"] == 5
    assert report["alerts"][0]["count"] == 5
    assert len(report["top_failed_ips"]) == 5
    assert report["top_failed_ips"][0] == {"ip": "192.0.2.1", "failure_count": 5}


def test_failures_outside_window_do_not_trigger_alert():
    events = [
        LogEvent(timestamp, "demo-root", "192.0.2.10", "failed", "authlog")
        for timestamp in ("2026-01-01T00:00:00", "2026-01-01T00:10:00")
    ]
    assert analyze_events(events, window_minutes=5, threshold=2)["flagged_ips"] == []


def test_csv_json_and_markdown_exports(tmp_path: Path):
    log = tmp_path / "auth.log"
    log.write_text(
        "".join(
            f"2026-12-26T10:00:0{index} user=demo-root ip=203.0.113.8 status=failed\n"
            for index in range(5)
        ),
        encoding="utf-8",
    )
    csv_path = tmp_path / "alerts.csv"
    json_path = tmp_path / "alerts.json"
    markdown_path = tmp_path / "alerts.md"
    result = main(
        [
            "--input", str(log),
            "--format", "sample",
            "--threshold", "5",
            "--csv-report", str(csv_path),
            "--json-report", str(json_path),
            "--markdown-report", str(markdown_path),
        ]
    )
    with csv_path.open(encoding="utf-8", newline="") as csv_file:
        csv_rows = list(csv.DictReader(csv_file))
    json_alerts = json.loads(json_path.read_text(encoding="utf-8"))
    markdown = markdown_path.read_text(encoding="utf-8")
    assert result == 0
    assert tuple(csv_rows[0]) == ALERT_FIELDS
    assert csv_rows[0]["ip"] == "203.0.113.8"
    assert csv_rows[0]["user"] == "demo-root"
    assert csv_rows[0]["count"] == "5"
    assert csv_rows[0]["rule_name"] == "brute_force_detection"
    assert json_alerts == [
        {
            "time": "2026-12-26T10:00:00 to 2026-12-26T10:00:04",
            "ip": "203.0.113.8",
            "user": "demo-root",
            "count": 5,
            "rule_name": "brute_force_detection",
        }
    ]
    assert "Risk:" in markdown and "Recommended fix:" in markdown


def test_bundled_samples_are_fake_authlog_data_and_auto_detect(tmp_path: Path):
    root = Path(__file__).resolve().parents[1]
    events, malformed = parse_log_files(
        [root / "sample_auth.log", root / "sample_auth_openssh.log"]
    )
    assert {event.format for event in events} == {"sample", "authlog"}
    assert any(event.status == "failed" for event in events)
    assert any(event.status == "accepted" for event in events)
    assert malformed >= 3
