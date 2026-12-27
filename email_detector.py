"""Rule-based email phishing risk analyzer (defensive, standard library only).

Evaluates sender/reply-to alignment, conceptual SPF/DKIM/DMARC outcomes,
urgency language, and embedded link structure using url_inspector.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass, field

from url_inspector import Finding, inspect_url

URGENCY_PHRASES = (
    "urgent",
    "immediately",
    "suspended",
    "within 24 hours",
    "final notice",
    "verify your account",
    "action required",
    "confirm your password",
    "locked out",
    "unauthorized access",
)


@dataclass
class EmailMessage:
    display_name: str
    sender: str
    reply_to: str
    subject: str
    body: str
    link_url: str = ""
    spf: str = "pass"    # pass | fail | none
    dkim: str = "pass"   # pass | fail | none
    dmarc: str = "pass"  # pass | fail | none


@dataclass
class DetectionReport:
    subject: str
    sender: str
    score: int
    risk_level: str
    categories: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _extract_domain(address: str) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+)", address.strip())
    return match.group(1).lower() if match else ""


def _classify_risk(score: int) -> str:
    if score >= 55:
        return "High Risk"
    if score >= 25:
        return "Moderate Risk"
    return "Low Risk"


def analyze_email(message: EmailMessage) -> DetectionReport:
    """Compute a transparent, rule-based phishing risk assessment."""
    findings: list[Finding] = []

    sender_domain = _extract_domain(message.sender)
    reply_domain = _extract_domain(message.reply_to)

    if reply_domain and sender_domain and reply_domain != sender_domain:
        findings.append(
            Finding(
                code="reply_to_mismatch",
                title="Reply-To domain differs from sender",
                category="Impersonation",
                weight=25,
                detail=(
                    f"Responses route to '{reply_domain}' instead of '{sender_domain}'."
                ),
            )
        )

    display_lower = message.display_name.lower()
    if sender_domain and any(
        hint in display_lower for hint in ("security", "it support", "payroll", "admin")
    ):
        if sender_domain.endswith((".example", ".invalid")) or "alert" in sender_domain:
            findings.append(
                Finding(
                    code="display_name_caution",
                    title="Privileged role in display name",
                    category="Impersonation",
                    weight=12,
                    detail="Verify the actual sender domain independently of the display name.",
                )
            )

    auth_failures = []
    for mechanism, status in (
        ("SPF", message.spf),
        ("DKIM", message.dkim),
        ("DMARC", message.dmarc),
    ):
        normalized = status.strip().lower()
        if normalized == "fail":
            auth_failures.append(f"{mechanism} fail")
        elif normalized == "none":
            auth_failures.append(f"{mechanism} missing")

    if auth_failures:
        fail_count = sum(1 for item in auth_failures if "fail" in item)
        weight = min(35, fail_count * 15 + (len(auth_failures) - fail_count) * 6)
        findings.append(
            Finding(
                code="auth_failure",
                title="Email authentication anomaly",
                category="Email Authentication Failure",
                weight=weight,
                detail=f"Observed conceptual check results: {', '.join(auth_failures)}.",
            )
        )

    combined_text = f"{message.subject} {message.body}".lower()
    matched_urgency = [phrase for phrase in URGENCY_PHRASES if phrase in combined_text]
    if matched_urgency:
        weight = min(28, 12 + (len(matched_urgency) - 1) * 6)
        sample = ", ".join(f"'{p}'" for p in matched_urgency[:3])
        findings.append(
            Finding(
                code="urgency_framing",
                title="Urgency or pressure language detected",
                category="Social Engineering",
                weight=weight,
                detail=f"Message uses pressure cues such as {sample}.",
            )
        )

    if message.link_url.strip():
        url_report = inspect_url(message.link_url)
        if url_report.findings:
            link_weight = min(35, max(10, round(url_report.score * 0.6)))
            findings.append(
                Finding(
                    code="suspicious_link",
                    title=f"Embedded link rated {url_report.risk_level}",
                    category="Impersonation",
                    weight=link_weight,
                    detail=f"Link host '{url_report.host or 'unknown'}' triggered {len(url_report.findings)} heuristic check(s).",
                )
            )
            if sender_domain and url_report.host and sender_domain not in url_report.host:
                findings.append(
                    Finding(
                        code="sender_link_mismatch",
                        title="Embedded link host differs from sender domain",
                        category="Impersonation",
                        weight=15,
                        detail=f"Sender is '{sender_domain}', but link points to '{url_report.host}'.",
                    )
                )

    score = min(100, sum(item.weight for item in findings))
    risk_level = _classify_risk(score)
    categories = sorted({item.category for item in findings})

    if risk_level == "High Risk":
        recommendation = (
            "Quarantine this message and verify the request through an independent "
            "channel (such as an internal directory or official portal)."
        )
    elif risk_level == "Moderate Risk":
        recommendation = (
            "Review carefully before interacting. Confirm the sender domain and "
            "avoid opening unexpected links."
        )
    else:
        recommendation = (
            "Low risk based on these heuristics. Continue following standard "
            "verification habits for sensitive requests."
        )

    return DetectionReport(
        subject=message.subject,
        sender=message.sender,
        score=score,
        risk_level=risk_level,
        categories=categories,
        findings=findings,
        recommendation=recommendation,
    )


def _run_demo() -> None:
    samples = [
        EmailMessage(
            display_name="Team Operations",
            sender="ops@example.com",
            reply_to="ops@example.com",
            subject="Quarterly Maintenance Window Summary",
            body="Hello team, the scheduled maintenance window completed on time with no downtime.",
            link_url="https://status.example.com/reports/q4",
            spf="pass",
            dkim="pass",
            dmarc="pass",
        ),
        EmailMessage(
            display_name="Account Security Team",
            sender="alerts@example-portal-notice.example",
            reply_to="helpdesk@untrusted-mail.example",
            subject="Urgent: Action Required Within 24 Hours",
            body="Your account will be suspended immediately unless you verify your account now.",
            link_url="http://192.0.2.45/examp1e-portal/verify-login",
            spf="fail",
            dkim="none",
            dmarc="fail",
        ),
    ]

    for index, sample in enumerate(samples, start=1):
        report = analyze_email(sample)
        print(f"=== Synthetic Demo {index}: {report.subject} ===")
        print(f"Risk Level: {report.risk_level} (Score: {report.score}/100)")
        if report.categories:
            print(f"Categories: {', '.join(report.categories)}")
        for finding in report.findings:
            print(f"  - [{finding.weight:+d}] {finding.title}: {finding.detail}")
        print(f"Recommendation: {report.recommendation}\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze email metadata and content for phishing risk indicators."
    )
    parser.add_argument("--demo", action="store_true", help="Run synthetic RFC 2606 demos")
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    parser.add_argument("--sender", default="ops@example.com")
    parser.add_argument("--reply-to", default="")
    parser.add_argument("--display-name", default="Sender")
    parser.add_argument("--subject", default="Notice")
    parser.add_argument("--body", default="")
    parser.add_argument("--link-url", default="")
    parser.add_argument("--spf", default="pass", choices=("pass", "fail", "none"))
    parser.add_argument("--dkim", default="pass", choices=("pass", "fail", "none"))
    parser.add_argument("--dmarc", default="pass", choices=("pass", "fail", "none"))
    args = parser.parse_args()

    if args.demo:
        _run_demo()
        return

    report = analyze_email(
        EmailMessage(
            display_name=args.display_name,
            sender=args.sender,
            reply_to=args.reply_to or args.sender,
            subject=args.subject,
            body=args.body,
            link_url=args.link_url,
            spf=args.spf,
            dkim=args.dkim,
            dmarc=args.dmarc,
        )
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Risk Level: {report.risk_level} (Score: {report.score}/100)")
        for item in report.findings:
            print(f"  - [{item.weight:+d}] {item.title}: {item.detail}")
        print(f"Recommendation: {report.recommendation}")


if __name__ == "__main__":
    main()
