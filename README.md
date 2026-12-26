# LogSentry

LogSentry parses synthetic authentication logs, normalizes supported formats, and
flags possible password guessing when an IP exceeds a configurable failure
threshold within a sliding time window.

## Week 3: Real Log Formats and Alert Reports

Python 3.10+ is required. Run the tests with:

```powershell
python -m pytest
```

Run the key-value sample (the default input) and write both reports:

```powershell
python logsentry.py --json-report alerts.json --markdown-report alerts.md
```

Process both included samples together:

```powershell
python logsentry.py --input sample_auth.log sample_auth_openssh.log `
  --window-minutes 5 --threshold 5 `
  --json-report alerts.json --markdown-report alerts.md
```

The parser detects formats per line and normalizes events to `timestamp`,
`user`, `ip`, `status` (`failed` or `accepted`), and `format` (`key_value` or
`openssh`). Malformed non-empty lines are skipped and counted. The CLI prints
the five IPs with the most failed events. An IP is flagged when it reaches the
threshold within any sliding window (defaults: five failures in five minutes).

### Report examples

JSON reports contain summary totals, the top-five failed IPs, and flagged IP
entries with total and in-window failure counts, the observed window, a
plain-language risk explanation, and a recommended fix:

```json
{
  "summary": {
    "total_events": 5,
    "failed_events": 5,
    "window_minutes": 5,
    "threshold": 5
  },
  "flagged_ips": [
    {
      "ip": "203.0.113.10",
      "failure_count": 5,
      "window_failure_count": 5,
      "window_start": "2026-12-26T10:00:00",
      "window_end": "2026-12-26T10:01:20",
      "risk_explanation": "5 failed authentication attempts from this IP occurred within 5 minutes, which may indicate password guessing.",
      "recommended_fix": "Verify whether the source is authorized, block or rate-limit it at the firewall, and enforce key-based SSH authentication with multi-factor authentication where available."
    }
  ]
}
```

The Markdown report provides a readable alert section for each flagged IP,
including its time window, risk, and recommended remediation, followed by the
top-five failure counts.

## Legal and ethical use

The bundled log files are synthetic examples and use documentation-only IP
ranges. Use LogSentry only on logs you own or are explicitly authorized to
analyze. Authentication logs can contain personal or sensitive information;
handle them according to applicable laws, organizational policy, and data
retention requirements. An alert is an indicator for investigation, not proof
of malicious activity.
