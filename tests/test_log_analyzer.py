import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from log_analyzer import build_report, detect_bruteforce, format_text, parse_log  # noqa: E402

SAMPLE = ROOT / "sample_auth.log"


class LogAnalyzerTests(unittest.TestCase):
    def test_parses_failed_and_accepted(self):
        events = parse_log(SAMPLE.read_text(encoding="utf-8").splitlines(), year=2026)
        kinds = [e.kind for e in events]
        self.assertEqual(kinds.count("failed"), 19)
        self.assertEqual(kinds.count("accepted"), 3)

    def test_detects_bruteforce_windows(self):
        events = parse_log(SAMPLE.read_text(encoding="utf-8").splitlines(), year=2026)
        failed = [e for e in events if e.kind == "failed"]
        alerts = detect_bruteforce(failed, threshold=5, window_minutes=10)
        ips = [a.ip for a in alerts]
        self.assertIn("203.0.113.45", ips)
        self.assertIn("203.0.113.77", ips)
        self.assertIn("192.0.2.200", ips)
        self.assertNotIn("192.0.2.88", ips)  # only 2 failures

    def test_report_summary_and_top_ip(self):
        events = parse_log(SAMPLE.read_text(encoding="utf-8").splitlines(), year=2026)
        report = build_report(events, threshold=5, window_minutes=10)
        self.assertEqual(report["summary"]["alerts"], 3)
        self.assertEqual(report["top_source_ips"][0]["ip"], "203.0.113.45")
        self.assertEqual(report["top_source_ips"][0]["failures"], 6)

    def test_text_format_contains_alerts(self):
        events = parse_log(SAMPLE.read_text(encoding="utf-8").splitlines(), year=2026)
        report = build_report(events, threshold=5, window_minutes=10)
        text = format_text(report)
        self.assertIn("AUTH LOG ANALYSIS", text)
        self.assertIn("[!] 6 failed logins", text)
        self.assertIn("203.0.113.45", text)

    def test_cli_json_output(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "log_analyzer.py"), str(SAMPLE), "--json", "--year", "2026"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)  # alerts found
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["failed_logins"], 19)
        self.assertEqual(len(payload["alerts"]), 3)


if __name__ == "__main__":
    unittest.main()
