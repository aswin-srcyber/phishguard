"""Unit tests for the PhishGuard Lab defensive Python toolkit."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from email_detector import EmailMessage, analyze_email
from url_inspector import inspect_url


class UrlInspectorTests(unittest.TestCase):
    def test_legitimate_https_url_is_low_risk(self) -> None:
        report = inspect_url("https://status.example.com/maintenance/dec-2026")
        self.assertEqual(report.risk_level, "Low Risk")
        self.assertLess(report.score, 25)

    def test_ip_http_verify_url_is_high_risk(self) -> None:
        report = inspect_url("http://192.0.2.45/examp1e-portal/verify-login")
        self.assertEqual(report.risk_level, "High Risk")
        codes = {item.code for item in report.findings}
        self.assertIn("insecure_scheme", codes)
        self.assertIn("ip_literal_host", codes)

    def test_lookalike_domain_is_flagged(self) -> None:
        report = inspect_url("https://login.examp1e-corp.net/confirm")
        codes = {item.code for item in report.findings}
        self.assertIn("lookalike_domain", codes)


class EmailDetectorTests(unittest.TestCase):
    def test_clean_message_scores_low(self) -> None:
        msg = EmailMessage(
            display_name="Team Ops",
            sender="ops@example.com",
            reply_to="ops@example.com",
            subject="Weekly release notes",
            body="Here is the summary of this week's routine updates.",
            link_url="https://docs.example.com/releases/latest",
            spf="pass",
            dkim="pass",
            dmarc="pass",
        )
        report = analyze_email(msg)
        self.assertEqual(report.risk_level, "Low Risk")
        self.assertEqual(report.findings, [])

    def test_mismatch_and_auth_failures_flag_high_risk(self) -> None:
        msg = EmailMessage(
            display_name="Account Security",
            sender="alert@example-notice.example",
            reply_to="reply@other-domain.invalid",
            subject="Urgent: Action required within 24 hours",
            body="Verify your account immediately to avoid suspension.",
            link_url="http://192.0.2.45/verify-account",
            spf="fail",
            dkim="none",
            dmarc="fail",
        )
        report = analyze_email(msg)
        self.assertEqual(report.risk_level, "High Risk")
        self.assertIn("Impersonation", report.categories)
        self.assertIn("Email Authentication Failure", report.categories)
        self.assertIn("Social Engineering", report.categories)


class ScenarioIntegrityTests(unittest.TestCase):
    def test_sample_scenarios_load_cleanly(self) -> None:
        scenario_path = Path(__file__).with_name("sample_scenarios.json")
        scenarios = json.loads(scenario_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(scenarios), 6)
        required_keys = {
            "id",
            "title",
            "sender",
            "reply_to",
            "subject",
            "body",
            "is_phishing",
            "category",
            "key_cues",
        }
        for scenario in scenarios:
            self.assertTrue(required_keys.issubset(scenario.keys()))


if __name__ == "__main__":
    unittest.main()
