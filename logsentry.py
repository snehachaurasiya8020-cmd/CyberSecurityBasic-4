#!/usr/bin/env python3
"""Parse authentication logs and report possible password brute-force activity."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable


ALERT_FIELDS = ("time", "ip", "user", "count", "rule_name")
_SAMPLE_RE = re.compile(
    r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
    r".*?\buser=(?P<user>\S+).*?\bip=(?P<ip>\S+).*?"
    r"\bstatus=(?P<status>failed|accepted)\b",
    re.IGNORECASE,
)
_AUTHLOG_RE = re.compile(
    r"^\s*(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<action>Failed|Accepted) password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class LogEvent:
    timestamp: str
    user: str
    ip: str
    status: str
    format: str


def _validated_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _parse_sample_line(line: str) -> LogEvent | None:
    match = _SAMPLE_RE.search(line)
    if match is None:
        return None
    ip = _validated_ip(match.group("ip"))
    if ip is None:
        return None
    try:
        raw_timestamp = match.group("timestamp").replace("Z", "+00:00")
        timestamp = datetime.fromisoformat(raw_timestamp)
        if timestamp.tzinfo is not None:
            timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
    except ValueError:
        return None
    return LogEvent(
        timestamp=timestamp.isoformat(),
        user=match.group("user"),
        ip=ip,
        status=match.group("status").lower(),
        format="sample",
    )


def _parse_authlog_line(line: str, year: int | None = None) -> LogEvent | None:
    match = _AUTHLOG_RE.search(line)
    if match is None:
        return None
    ip = _validated_ip(match.group("ip"))
    if ip is None:
        return None
    try:
        timestamp = datetime.strptime(
            f"{year or datetime.now().year} {match.group('month')} "
            f"{match.group('day')} {match.group('clock')}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        return None
    return LogEvent(
        timestamp=timestamp.isoformat(),
        user=match.group("user"),
        ip=ip,
        status=match.group("action").lower(),
        format="authlog",
    )


def parse_log_line(
    line: str, year: int | None = None, format: str = "auto"
) -> LogEvent | None:
    """Parse one sample or Linux auth.log line into the common event schema."""
    if format not in {"auto", "sample", "authlog"}:
        raise ValueError("format must be 'auto', 'sample', or 'authlog'")
    if format in {"auto", "sample"}:
        event = _parse_sample_line(line)
        if event is not None or format == "sample":
            return event
    return _parse_authlog_line(line, year)


def parse_log_files(
    paths: Iterable[Path], format: str = "auto"
) -> tuple[list[LogEvent], int]:
    """Read log files and return normalized events plus malformed-line count."""
    if format not in {"auto", "sample", "authlog"}:
        raise ValueError("format must be 'auto', 'sample', or 'authlog'")

    events: list[LogEvent] = []
    malformed = 0
    for path in paths:
        with path.open(encoding="utf-8", errors="replace") as log_file:
            for line in log_file:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                event = parse_log_line(line, format=format)
                if event is None:
                    malformed += 1
                else:
                    events.append(event)
    return events, malformed


def _event_datetime(event: LogEvent) -> datetime:
    parsed = datetime.fromisoformat(event.timestamp)
    if parsed.tzinfo is not None:
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def analyze_events(
    events: Iterable[LogEvent], window_minutes: int = 5, threshold: int = 5
) -> dict:
    """Summarize failures and flag IPs exceeding a sliding-window threshold."""
    if window_minutes <= 0 or threshold <= 0:
        raise ValueError("window_minutes and threshold must be positive")

    all_events = list(events)
    failures_by_ip: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    for event in all_events:
        if event.status == "failed":
            failures_by_ip[event.ip].append((_event_datetime(event), event.user))

    top_failed_ips = [
        {"ip": ip, "failure_count": count}
        for ip, count in Counter(
            event.ip for event in all_events if event.status == "failed"
        ).most_common(5)
    ]

    flagged_ips = []
    alerts = []
    window = timedelta(minutes=window_minutes)
    rule_name = "brute_force_detection"
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda item: item[0])
        left = 0
        best_start = 0
        best_end = -1
        for right, (timestamp, _) in enumerate(failures):
            while timestamp - failures[left][0] > window:
                left += 1
            if right - left > best_end - best_start:
                best_start, best_end = left, right

        count_in_window = best_end - best_start + 1
        if count_in_window >= threshold:
            start_time = failures[best_start][0].isoformat()
            end_time = failures[best_end][0].isoformat()
            window_users = sorted({user for _, user in failures[best_start : best_end + 1]})
            flagged_ips.append(
                {
                    "ip": ip,
                    "failure_count": len(failures),
                    "window_failure_count": count_in_window,
                    "window_start": start_time,
                    "window_end": end_time,
                    "risk_explanation": (
                        f"{count_in_window} failed authentication attempts from this IP "
                        f"occurred within {window_minutes} minutes, which may indicate "
                        "password guessing."
                    ),
                    "recommended_fix": (
                        "Verify whether the source is authorized, block or rate-limit it "
                        "at the firewall, and enforce key-based SSH authentication with "
                        "multi-factor authentication where available."
                    ),
                }
            )
            alerts.append(
                {
                    "time": f"{start_time} to {end_time}",
                    "ip": ip,
                    "user": ", ".join(window_users),
                    "count": count_in_window,
                    "rule_name": rule_name,
                }
            )

    flagged_ips.sort(key=lambda item: (-item["window_failure_count"], item["ip"]))
    alerts.sort(key=lambda item: (-item["count"], item["ip"]))
    return {
        "summary": {
            "total_events": len(all_events),
            "failed_events": sum(len(items) for items in failures_by_ip.values()),
            "window_minutes": window_minutes,
            "threshold": threshold,
        },
        "flagged_ips": flagged_ips,
        "top_failed_ips": top_failed_ips,
        "alerts": alerts,
    }


def render_markdown_report(report: dict) -> str:
    summary = report["summary"]
    lines = [
        "# LogSentry Alert Report",
        "",
        f"- Events parsed: {summary['total_events']}",
        f"- Failed events: {summary['failed_events']}",
        f"- Detection rule: at least {summary['threshold']} failures in "
        f"{summary['window_minutes']} minutes",
        "",
        "## Flagged IPs",
        "",
    ]
    if not report["flagged_ips"]:
        lines.append("No IPs met the alert threshold.")
    else:
        for item in report["flagged_ips"]:
            lines.extend(
                [
                    f"### `{item['ip']}`",
                    "",
                    f"- Failed attempts: {item['failure_count']} total; "
                    f"{item['window_failure_count']} in the alert window",
                    f"- Window: {item['window_start']} to {item['window_end']}",
                    f"- Risk: {item['risk_explanation']}",
                    f"- Recommended fix: {item['recommended_fix']}",
                    "",
                ]
            )
    lines.extend(["## Top 5 Failed IPs", ""])
    if report["top_failed_ips"]:
        lines.extend(
            f"- `{item['ip']}`: {item['failure_count']} failures"
            for item in report["top_failed_ips"]
        )
    else:
        lines.append("No failed authentication events.")
    return "\n".join(lines) + "\n"


def _write_reports(
    report: dict,
    csv_path: Path | None,
    json_path: Path | None,
    markdown_path: Path | None,
) -> None:
    if csv_path:
        with csv_path.open("w", encoding="utf-8", newline="") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=ALERT_FIELDS)
            writer.writeheader()
            writer.writerows(report["alerts"])
    if json_path:
        json_path.write_text(
            json.dumps(report["alerts"], indent=2) + "\n", encoding="utf-8"
        )
    if markdown_path:
        markdown_path.write_text(render_markdown_report(report), encoding="utf-8")


def _print_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        if rows
        else len(headers[index])
        for index in range(len(headers))
    ]
    border = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    print(border)
    print("| " + " | ".join(value.ljust(widths[index]) for index, value in enumerate(headers)) + " |")
    print(border)
    for row in rows:
        print("| " + " | ".join(value.ljust(widths[index]) for index, value in enumerate(row)) + " |")
    print(border)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        nargs="+",
        type=Path,
        default=[Path(__file__).with_name("sample_auth.log")],
        help="log file(s); defaults to sample_auth.log",
    )
    parser.add_argument(
        "--format",
        choices=("auto", "sample", "authlog"),
        default="auto",
        help="auto-detect each line, or parse only sample/authlog format",
    )
    parser.add_argument("--window-minutes", type=int, default=5)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument(
        "--csv-report", type=Path, default=Path("alerts.csv"),
        help="CSV alert output (default: alerts.csv)",
    )
    parser.add_argument(
        "--json-report", type=Path, default=Path("alerts.json"),
        help="JSON alert output (default: alerts.json)",
    )
    parser.add_argument(
        "--markdown-report", type=Path, help="optional Markdown summary output"
    )
    args = parser.parse_args(argv)

    try:
        events, malformed = parse_log_files(args.input, format=args.format)
        report = analyze_events(events, args.window_minutes, args.threshold)
        _write_reports(
            report, args.csv_report, args.json_report, args.markdown_report
        )
    except FileNotFoundError as exc:
        missing_path = exc.filename or str(exc)
        print(f"logsentry: input file not found: {missing_path}", file=sys.stderr)
        return 2
    except PermissionError as exc:
        print(f"logsentry: cannot read or write file: {exc.filename or exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"logsentry: {exc}", file=sys.stderr)
        return 2

    flagged_rows = [
        (
            item["ip"],
            str(item["window_failure_count"]),
            item["window_start"],
            item["window_end"],
        )
        for item in report["flagged_ips"]
    ]
    top_rows = [
        (item["ip"], str(item["failure_count"]))
        for item in report["top_failed_ips"]
    ]

    print(
        f"Parsed {len(events)} events; skipped {malformed} malformed lines "
        f"from {len(args.input)} file(s)."
    )
    if not events:
        print("No parseable log records found; input may be empty or malformed.")
    print("\nTop 5 failed IPs")
    _print_table(("IP", "Failures"), top_rows or [("None", "0")])
    print("\nBrute-force alerts")
    _print_table(
        ("IP", "Window failures", "Window start", "Window end"),
        flagged_rows or [("None", "0", "-", "-")],
    )
    print(f"CSV report: {args.csv_report}")
    print(f"JSON report: {args.json_report}")
    if args.markdown_report:
        print(f"Markdown report: {args.markdown_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
