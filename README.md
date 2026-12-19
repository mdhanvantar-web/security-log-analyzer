# security-log-analyzer

Small Python CLI that parses SSH-style auth logs and flags brute-force patterns. Built as a SOC-fundamentals portfolio project — no external dependencies.

## What it does

- Parses `Failed password` and `Accepted ...` syslog-style lines
- Counts failures by source IP, username, and hour
- Flags IPs with >= N failed logins inside a rolling time window
- Prints a human-readable report or JSON
- Exit code `2` when alerts are found (useful in scripts/CI), `0` when clean

## Run

```bash
python log_analyzer.py sample_auth.log
python log_analyzer.py sample_auth.log --threshold 5 --window-minutes 10
python log_analyzer.py sample_auth.log --json
python log_analyzer.py /var/log/auth.log --year 2026 --output report.txt
```

## Sample output

```text
AUTH LOG ANALYSIS
============================================================
Events parsed:            22
Failed logins:            19
Accepted logins:          3
Unique source IPs:        4
Unique usernames:         9
Brute-force alerts:       3

ALERTS
------------------------------------------------------------
[!] 6 failed logins within 10 minute(s) from 203.0.113.45; targeted 5 usernames (possible spray)
    window: 2026-12-18 06:01:12 -> 2026-12-18 06:02:18
    users:  admin, oracle, postgres, root, test
...
```

## Why this matters for SOC work

The same logic maps to real triage:

| Signal in this tool | SOC meaning |
|---|---|
| Many failures from one IP in a short window | Brute-force / password spray candidate |
| Multiple usernames from one IP | Spray rather than a single mistyped password |
| Failed logins followed by a success from same IP | Escalate — possible compromise |
| Failures spread over hours | Noisy scan or low-and-slow attempt |

A next step is a Wazuh decoder/rule for the same pattern and a one-page triage note (evidence to collect, when to escalate).

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limitations (honest)

- Handles common OpenSSH syslog lines, not every auth format.
- Syslog timestamps have no year; pass `--year` when analyzing old logs.
- Rolling-window detection is per source IP only (no distributed spray correlation).
- This is a learning artifact, not production SIEM logic.

## Files

- `log_analyzer.py` — CLI and analysis logic
- `sample_auth.log` — synthetic sample data
- `tests/test_log_analyzer.py` — unit tests
- `README.md` — this file
