"""Safe, offline URL structure and lookalike-domain inspector.

This module analyzes URL strings locally using Python's standard library only.
It never resolves DNS, fetches remote web pages, or sends network traffic.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

PROTECTED_DOMAINS = (
    "example-bank.com",
    "example-portal.org",
    "example-corp.net",
)

SUSPICIOUS_PATH_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "reset",
    "password",
    "account",
    "token",
    "confirm",
    "urgent",
)

HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
})


@dataclass
class Finding:
    code: str
    title: str
    category: str
    weight: int
    detail: str


@dataclass
class UrlReport:
    url: str
    scheme: str
    host: str
    score: int
    risk_level: str
    categories: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _normalize_lookalike(label: str) -> str:
    return label.lower().replace("rn", "m").replace("vv", "w").translate(HOMOGLYPH_MAP)


def _is_ip_address(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _extract_registered_domain(host: str) -> str:
    parts = [p for p in host.lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def _edit_distance_one_or_two(a: str, b: str) -> bool:
    """Return True if strings differ by 1-2 edits using a bounded Levenshtein check."""
    if a == b or abs(len(a) - len(b)) > 2:
        return False
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return 1 <= prev[-1] <= 2


def _classify_risk(score: int) -> str:
    if score >= 55:
        return "High Risk"
    if score >= 25:
        return "Moderate Risk"
    return "Low Risk"


def inspect_url(
    raw_url: str,
    protected_domains: tuple[str, ...] = PROTECTED_DOMAINS,
) -> UrlReport:
    """Analyze a URL string for structural and lookalike phishing indicators."""
    candidate = raw_url.strip()
    if not candidate:
        return UrlReport(
            url="",
            scheme="",
            host="",
            score=0,
            risk_level="Low Risk",
            recommendation="Provide a valid URL string to analyze.",
        )

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = f"http://{candidate}"

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    findings: list[Finding] = []

    if scheme == "http":
        findings.append(
            Finding(
                code="insecure_scheme",
                title="Unencrypted HTTP scheme",
                category="Email Authentication Failure",
                weight=20,
                detail="Sensitive account actions should require HTTPS encryption.",
            )
        )

    if "@" in parsed.netloc:
        findings.append(
            Finding(
                code="userinfo_trick",
                title="Credential separator (@) in authority",
                category="Impersonation",
                weight=35,
                detail="Text before '@' can disguise the true destination host.",
            )
        )

    if host and _is_ip_address(host):
        findings.append(
            Finding(
                code="ip_literal_host",
                title="Raw IP address used as host",
                category="Impersonation",
                weight=35,
                detail="Legitimate portals normally use a registered domain name.",
            )
        )

    if "xn--" in host:
        findings.append(
            Finding(
                code="punycode_host",
                title="Punycode internationalized domain",
                category="Impersonation",
                weight=25,
                detail="IDN prefixes can visually imitate trusted ASCII domains.",
            )
        )

    labels = [p for p in host.split(".") if p]
    if len(labels) >= 4 and not _is_ip_address(host):
        findings.append(
            Finding(
                code="deep_subdomains",
                title="Excessive subdomain nesting",
                category="Impersonation",
                weight=18,
                detail="Deep subdomains can push the real domain out of quick view.",
            )
        )

    registered = _extract_registered_domain(host)
    if host and not _is_ip_address(host):
        norm_registered = _normalize_lookalike(registered)
        for trusted in protected_domains:
            trusted_lower = trusted.lower()
            if registered == trusted_lower:
                break
            base_trusted = trusted_lower.split(".")[0]
            norm_host_label = _normalize_lookalike(registered.split(".")[0])
            if (
                base_trusted in host
                or norm_registered == trusted_lower
                or _edit_distance_one_or_two(norm_host_label, base_trusted)
            ):
                findings.append(
                    Finding(
                        code="lookalike_domain",
                        title=f"Possible lookalike of {trusted_lower}",
                        category="Impersonation",
                        weight=40,
                        detail="The host closely resembles a protected reference domain.",
                    )
                )
                break

    matched_keywords = [kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in path_and_query]
    if matched_keywords:
        sample = ", ".join(matched_keywords[:3])
        findings.append(
            Finding(
                code="sensitive_keywords",
                title="Account-action terms in path or query",
                category="Social Engineering",
                weight=15,
                detail=f"Found sensitive action terms ({sample}) in the destination URL.",
            )
        )

    if len(candidate) > 95:
        findings.append(
            Finding(
                code="long_url",
                title="Unusually long URL string",
                category="Impersonation",
                weight=10,
                detail="Overly long URLs can obscure parameters or the destination host.",
            )
        )

    score = min(100, sum(item.weight for item in findings))
    risk_level = _classify_risk(score)
    categories = sorted({item.category for item in findings})

    if risk_level == "High Risk":
        recommendation = (
            "Do not follow this link. Verify the destination independently by "
            "typing the known official address directly into your browser."
        )
    elif risk_level == "Moderate Risk":
        recommendation = (
            "Treat this link cautiously and confirm the registered domain and "
            "encryption status before opening."
        )
    else:
        recommendation = (
            "No major structural anomalies detected, though you should still "
            "verify unfamiliar links against official bookmarks."
        )

    return UrlReport(
        url=candidate,
        scheme=scheme,
        host=host,
        score=score,
        risk_level=risk_level,
        categories=categories,
        findings=findings,
        recommendation=recommendation,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Inspect a URL locally for phishing structure indicators."
    )
    parser.add_argument("url", help="URL string to analyze (never fetched)")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args()

    report = inspect_url(args.url)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return

    print(f"URL:        {report.url}")
    print(f"Host:       {report.host or '(none)'}")
    print(f"Risk Level: {report.risk_level} (Score: {report.score}/100)")
    if report.categories:
        print(f"Categories: {', '.join(report.categories)}")
    if report.findings:
        print("\nFindings:")
        for item in report.findings:
            print(f"  - [{item.weight:+d}] {item.title}: {item.detail}")
    print(f"\nRecommendation: {report.recommendation}")


if __name__ == "__main__":
    main()
