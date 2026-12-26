#!/usr/bin/env python3
"""Parse authentication logs and report possible password brute-force activity."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable


_KEY_VALUE_RE = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
    r".*?\buser=(?P<user>\S+).*?\bip=(?P<ip>[0-9a-fA-F:.]+).*?"
    r"\bstatus=(?P<status>failed|accepted)\b",
    re.IGNORECASE,
)
_OPENSSH_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+"
    r"(?P<action>Failed|Accepted) password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class LogEvent:
    timestamp: str
    user: str
    ip: str
    status: str
    format: str


def parse_log_line(line: str, year: int | None = None) -> LogEvent | None:
    """Parse one supported authentication-log line into the common schema."""
    match = _KEY_VALUE_RE.search(line)
    if match:
        try:
            raw_timestamp = match.group("timestamp").replace("Z", "+00:00")
            parsed_timestamp = datetime.fromisoformat(raw_timestamp)
            if parsed_timestamp.tzinfo is not None:
                parsed_timestamp = parsed_timestamp.astimezone(timezone.utc).replace(tzinfo=None)
            timestamp = parsed_timestamp.isoformat()
        except ValueError:
            return None
        return LogEvent(
            timestamp=timestamp,
            user=match.group("user"),
            ip=match.group("ip"),
            status=match.group("status").lower(),
            format="key_value",
        )

    match = _OPENSSH_RE.search(line)
    if match:
        try:
            parsed = datetime.strptime(
                f"{year or datetime.now().year} {match.group('month')} "
                f"{match.group('day')} {match.group('clock')}",
                "%Y %b %d %H:%M:%S",
            )
        except ValueError:
            return None
        return LogEvent(
            timestamp=parsed.isoformat(),
            user=match.group("user"),
            ip=match.group("ip"),
            status=match.group("action").lower(),
            format="openssh",
        )
    return None


def parse_log_files(paths: Iterable[Path]) -> tuple[list[LogEvent], int]:
    """Read one or more log files; return parsed events and malformed-line count."""
    events: list[LogEvent] = []
    malformed = 0
    for path in paths:
        with path.open(encoding="utf-8", errors="replace") as log_file:
            for line in log_file:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                event = parse_log_line(line)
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
    """Summarize failed logins and identify IPs exceeding a sliding-window threshold."""
    if window_minutes <= 0 or threshold <= 0:
        raise ValueError("window_minutes and threshold must be positive")

    all_events = list(events)
    failures_by_ip: dict[str, list[datetime]] = defaultdict(list)
    for event in all_events:
        if event.status == "failed":
            failures_by_ip[event.ip].append(_event_datetime(event))

    top_failed_ips = [
        {"ip": ip, "failure_count": count}
        for ip, count in Counter(event.ip for event in all_events if event.status == "failed")
        .most_common(5)
    ]

    flagged_ips = []
    window = timedelta(minutes=window_minutes)
    for ip, timestamps in failures_by_ip.items():
        timestamps.sort()
        left = 0
        best_start = 0
        best_end = -1
        for right, timestamp in enumerate(timestamps):
            while timestamp - timestamps[left] > window:
                left += 1
            if right - left > best_end - best_start:
                best_start, best_end = left, right

        count_in_window = best_end - best_start + 1
        if count_in_window >= threshold:
            flagged_ips.append(
                {
                    "ip": ip,
                    "failure_count": len(timestamps),
                    "window_failure_count": count_in_window,
                    "window_start": timestamps[best_start].isoformat(),
                    "window_end": timestamps[best_end].isoformat(),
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

    flagged_ips.sort(key=lambda item: (-item["window_failure_count"], item["ip"]))
    return {
        "summary": {
            "total_events": len(all_events),
            "failed_events": sum(len(items) for items in failures_by_ip.values()),
            "window_minutes": window_minutes,
            "threshold": threshold,
        },
        "flagged_ips": flagged_ips,
        "top_failed_ips": top_failed_ips,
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


def _write_reports(report: dict, json_path: Path | None, markdown_path: Path | None) -> None:
    if json_path:
        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if markdown_path:
        markdown_path.write_text(render_markdown_report(report), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        nargs="+",
        type=Path,
        default=[Path(__file__).with_name("sample_auth.log")],
        help="log file(s); formats are detected per line",
    )
    parser.add_argument("--window-minutes", type=int, default=5)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--json-report", type=Path, help="write a JSON alert report")
    parser.add_argument("--markdown-report", type=Path, help="write a Markdown alert report")
    args = parser.parse_args(argv)

    try:
        events, malformed = parse_log_files(args.input)
        report = analyze_events(events, args.window_minutes, args.threshold)
        _write_reports(report, args.json_report, args.markdown_report)
    except (OSError, ValueError) as exc:
        print(f"logsentry: {exc}", file=sys.stderr)
        return 2

    print(f"Parsed {len(events)} events; skipped {malformed} malformed lines.")
    print("Top failed IPs:")
    for item in report["top_failed_ips"]:
        print(f"  {item['ip']}: {item['failure_count']}")
    print(f"Flagged IPs: {len(report['flagged_ips'])}")
    if args.json_report:
        print(f"JSON report: {args.json_report}")
    if args.markdown_report:
        print(f"Markdown report: {args.markdown_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
