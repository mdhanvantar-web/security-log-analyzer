#!/usr/bin/env python3
"""Analyze SSH-style auth logs for failed logins and brute-force patterns.

Examples:
    python log_analyzer.py sample_auth.log
    python log_analyzer.py sample_auth.log --threshold 5 --window-minutes 10
    python log_analyzer.py sample_auth.log --json
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

FAILED_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<service>\S+?)(?:\[\d+\])?:\s+"
    r"Failed password for (?:(?:invalid user|illegal user) )?(?P<user>\S+)"
    r" from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

ACCEPTED_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<service>\S+?)(?:\[\d+\])?:\s+"
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass
class Event:
    timestamp: datetime
    host: str
    user: str
    ip: str
    kind: str  # "failed" or "accepted"
    raw: str


@dataclass
class Alert:
    ip: str
    failures: int
    window_minutes: int
    first_seen: str
    last_seen: str
    users_targeted: list[str]
    reason: str


def parse_timestamp(month: str, day: str, time_str: str, year: int) -> datetime:
    month_num = MONTHS.get(month)
    if month_num is None:
        raise ValueError(f"Unknown month: {month}")
    hour, minute, second = (int(part) for part in time_str.split(":"))
    return datetime(year, month_num, int(day), hour, minute, second)


def parse_line(line: str, year: int) -> Event | None:
    line = line.rstrip("\n")
    failed = FAILED_RE.match(line)
    if failed:
        ts = parse_timestamp(failed["month"], failed["day"], failed["time"], year)
        return Event(ts, failed["host"], failed["user"], failed["ip"], "failed", line)
    accepted = ACCEPTED_RE.match(line)
    if accepted:
        ts = parse_timestamp(accepted["month"], accepted["day"], accepted["time"], year)
        return Event(ts, accepted["host"], accepted["user"], accepted["ip"], "accepted", line)
    return None


def parse_log(lines: Iterable[str], year: int | None = None) -> list[Event]:
    year = datetime.now().year if year is None else year
    events: list[Event] = []
    for line in lines:
        event = parse_line(line, year)
        if event:
            events.append(event)
    return events


def detect_bruteforce(
    failed_events: list[Event], threshold: int, window_minutes: int
) -> list[Alert]:
    """Flag IPs with >= threshold failures within any rolling window."""
    alerts: list[Alert] = []
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in failed_events:
        by_ip[event.ip].append(event)

    window = timedelta(minutes=window_minutes)
    for ip, events in sorted(by_ip.items()):
        events.sort(key=lambda e: e.timestamp)
        # Sliding window: find the densest window for reporting.
        best_start = 0
        best_end = 0
        start = 0
        for end in range(len(events)):
            while events[end].timestamp - events[start].timestamp > window:
                start += 1
            count = end - start + 1
            if count > (best_end - best_start + 1):
                best_start, best_end = start, end
        best_count = best_end - best_start + 1
        if best_count >= threshold:
            window_events = events[best_start : best_end + 1]
            users = sorted({e.user for e in window_events})
            reason = (
                f"{best_count} failed logins within {window_minutes} minute(s) "
                f"from {ip}"
            )
            if len(users) >= 3:
                reason += f"; targeted {len(users)} usernames (possible spray)"
            alerts.append(
                Alert(
                    ip=ip,
                    failures=best_count,
                    window_minutes=window_minutes,
                    first_seen=window_events[0].timestamp.isoformat(sep=" "),
                    last_seen=window_events[-1].timestamp.isoformat(sep=" "),
                    users_targeted=users,
                    reason=reason,
                )
            )
    alerts.sort(key=lambda a: (-a.failures, a.ip))
    return alerts


def build_report(events: list[Event], threshold: int, window_minutes: int) -> dict:
    failed = [e for e in events if e.kind == "failed"]
    accepted = [e for e in events if e.kind == "accepted"]
    alerts = detect_bruteforce(failed, threshold, window_minutes)

    by_ip = Counter(e.ip for e in failed)
    by_user = Counter(e.user for e in failed)
    by_hour = Counter(e.timestamp.strftime("%Y-%m-%d %H:00") for e in failed)

    return {
        "summary": {
            "total_events_parsed": len(events),
            "failed_logins": len(failed),
            "accepted_logins": len(accepted),
            "unique_source_ips": len(by_ip),
            "unique_usernames_targeted": len(by_user),
            "alerts": len(alerts),
        },
        "alerts": [asdict(a) for a in alerts],
        "top_source_ips": [{"ip": ip, "failures": n} for ip, n in by_ip.most_common(10)],
        "top_usernames": [{"user": u, "failures": n} for u, n in by_user.most_common(10)],
        "failures_by_hour": [{"hour": h, "failures": n} for h, n in sorted(by_hour.items())],
    }


def format_text(report: dict) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append("AUTH LOG ANALYSIS")
    lines.append("=" * 60)
    lines.append(f"Events parsed:            {s['total_events_parsed']}")
    lines.append(f"Failed logins:            {s['failed_logins']}")
    lines.append(f"Accepted logins:          {s['accepted_logins']}")
    lines.append(f"Unique source IPs:        {s['unique_source_ips']}")
    lines.append(f"Unique usernames:         {s['unique_usernames_targeted']}")
    lines.append(f"Brute-force alerts:       {s['alerts']}")
    lines.append("")

    lines.append("ALERTS")
    lines.append("-" * 60)
    if not report["alerts"]:
        lines.append("No brute-force patterns detected at the configured threshold.")
    for alert in report["alerts"]:
        lines.append(f"[!] {alert['reason']}")
        lines.append(f"    window: {alert['first_seen']} -> {alert['last_seen']}")
        lines.append(f"    users:  {', '.join(alert['users_targeted'])}")
    lines.append("")

    lines.append("TOP SOURCE IPS (failed logins)")
    lines.append("-" * 60)
    for row in report["top_source_ips"]:
        lines.append(f"{row['failures']:>5}  {row['ip']}")
    if not report["top_source_ips"]:
        lines.append("(none)")
    lines.append("")

    lines.append("TOP USERNAMES TARGETED")
    lines.append("-" * 60)
    for row in report["top_usernames"]:
        lines.append(f"{row['failures']:>5}  {row['user']}")
    if not report["top_usernames"]:
        lines.append("(none)")
    lines.append("")

    lines.append("FAILURES BY HOUR")
    lines.append("-" * 60)
    for row in report["failures_by_hour"]:
        lines.append(f"{row['failures']:>5}  {row['hour']}")
    if not report["failures_by_hour"]:
        lines.append("(none)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze SSH auth logs for failed logins and brute-force patterns.")
    parser.add_argument("logfile", help="Path to an auth.log-style text file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed logins from one IP to trigger an alert (default: 5)")
    parser.add_argument("--window-minutes", type=int, default=10, help="Rolling window in minutes for brute-force detection (default: 10)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="Year to assume for syslog timestamps (default: current year)")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    parser.add_argument("--output", help="Write report to a file instead of stdout")
    args = parser.parse_args(argv)

    if args.threshold < 1:
        parser.error("--threshold must be >= 1")
    if args.window_minutes < 1:
        parser.error("--window-minutes must be >= 1")

    path = Path(args.logfile)
    if not path.exists():
        parser.error(f"log file not found: {path}")

    events = parse_log(path.read_text(encoding="utf-8", errors="replace").splitlines(), year=args.year)
    report = build_report(events, threshold=args.threshold, window_minutes=args.window_minutes)
    output = json.dumps(report, indent=2) if args.json else format_text(report)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    return 2 if report["alerts"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
