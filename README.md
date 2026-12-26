# LogSentry

LogSentry parses synthetic authentication logs, normalizes supported formats,
and identifies possible password guessing with a configurable sliding-window
rule. It retains the Week 1 sample-log parser and Week 2 brute-force detection
and top-five failed-IP summary.

## Week 3: Real Log Formats and Alert Reports

Requires Python 3.10 or later. Run tests with:

```powershell
python -m pytest
```

### Parse formats

`--format` accepts `auto` (default), `sample`, or `authlog`. Auto-detection
checks each line, so the included samples can be analyzed together:

```powershell
python logsentry.py --input sample_auth.log sample_auth_openssh.log --format auto
```

Select one format explicitly:

```powershell
python logsentry.py --input sample_auth.log --format sample
python logsentry.py --input sample_auth_openssh.log --format authlog
```

The normalized event fields are `timestamp`, `user`, `ip`, `status` (`failed`
or `accepted`), and `format` (`sample` or `authlog`). Non-empty malformed
records are skipped and counted. Empty files are handled without errors;
missing or unreadable files produce a friendly CLI message. The terminal
summary includes a top-five failed-IP table and a brute-force alert table.

### Alert rules and exports

The default rule flags an IP with at least five failed logins within any
five-minute sliding window. Set a different threshold or window as needed:

```powershell
python logsentry.py --input sample_auth.log sample_auth_openssh.log `
  --format auto --window-minutes 5 --threshold 5 `
  --csv-report alerts.csv --json-report alerts.json `
  --markdown-report alerts.md
```

CSV and JSON exports default to `alerts.csv` and `alerts.json`. Each alert
contains its time window, IP, usernames seen in that window, failure count,
and rule name:

```json
[
  {
    "time": "2026-12-26T10:00:00 to 2026-12-26T10:01:20",
    "ip": "203.0.113.10",
    "user": "demo-admin, demo-root",
    "count": 5,
    "rule_name": "brute_force_detection"
  }
]
```

`--markdown-report` optionally writes a readable report with alert windows,
plain-language risk explanations, recommended fixes, and top failed IPs.

## Legal and ethical use

The bundled records are synthetic, use fake demo usernames, and use only
private or documentation/sample IP ranges. Analyze only logs you own or are
explicitly authorized to review. Authentication logs may contain personal or
sensitive information; follow applicable laws, organizational policy, and
retention requirements. Alerts are indicators for investigation, not proof of
malicious activity.

## Week 4: Dashboard and Incident Summary

The Streamlit dashboard uses the same parser and sliding-window detector as
the CLI. It accepts one or more `.log` or `.txt` files and displays total
logins, failed logins, alerts, a minute-grouped failed-login chart, and a
flagged-IP table with private/public/special IP scope coloring.

Install the dependencies and start the dashboard from the project directory:

```powershell
python -m pip install -r requirements.txt
streamlit run app.py
```

### Dashboard screenshot

<!-- Screenshot placeholder: add a dashboard screenshot here. -->

See [INCIDENT.md](INCIDENT.md) for the one-page analysis of the bundled sample
logs.

The bundled sample logs are synthetic, use fake demo usernames, and contain
only private or documentation/sample IP ranges. Analyze only logs you own or
are explicitly authorized to review. Handle uploaded authentication logs as
sensitive data and follow applicable laws, organizational policy, and
retention requirements. Detection alerts are leads for investigation, not
proof of compromise.
