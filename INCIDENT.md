# Incident Summary: Synthetic Authentication Logs

## Summary and timeline

The two bundled synthetic logs contain **11 parseable authentication events**:
**9 failed** and **2 accepted**. Four additional non-empty lines were malformed
and skipped. The detector flags at least five failed logins from one IP within
five minutes; it produced **one alert**.

- **10:00:00–10:01:20, Dec 26:** `203.0.113.10` made five failed attempts
  against `demo-admin` and `demo-root`. This meets the detector threshold and
  is the sole alert.
- **10:02:00:** A login for `demo-analyst` was accepted from
  `198.51.100.23`.
- **10:03:00–10:04:00:** `10.23.4.42` made four failed attempts against
  `demo-guest` and `demo-root`; this is below the five-attempt threshold.
- **10:04:20:** A login for `demo-analyst` was accepted from `192.168.2.50`.

## Impact and confidence

The alert indicates concentrated password-guessing activity in the synthetic
data, not proof of malicious intent or account compromise. The accepted
logins came from different IPs than the failed-attempt sources, and these
records alone cannot establish whether either successful login was authorized
or related. The sample uses documentation and private IP ranges and fake
usernames; it describes no real system or user impact.

## Recommended actions

1. Apply per-source and per-account rate limits with monitoring and temporary
   backoff; tune thresholds to avoid blocking legitimate users.
2. Use progressive account lockout or challenge controls after repeated
   failures, with safeguards against denial-of-service abuse.
3. Require multi-factor authentication for interactive and administrative
   accounts.
4. Prefer SSH keys or another strong phishing-resistant method and disable
   password-based SSH authentication where operationally feasible.
5. Review successful-login context and surrounding authentication records,
   then reset credentials or revoke sessions only if investigation warrants it.
