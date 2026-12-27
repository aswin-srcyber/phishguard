# PhishGuard Lab — Python Defensive Toolkit

A self-contained, standard-library Python toolkit for learning phishing awareness, email security concepts, and rule-based detection heuristics.

> **Educational Scope:** All scenarios and demo addresses use reserved RFC 2606 example domains (`example.com`, `example.org`, `example.net`) and RFC 5737 documentation IPs (`192.0.2.x`). This toolkit is strictly defensive: it does not send emails, host fake websites, or harvest credentials.

## Contents

- `email_detector.py` — Rule-based email risk analyzer (domain mismatch, authentication indicators, urgency framing, and embedded link inspection).
- `url_inspector.py` — Safe URL structure and lookalike-domain heuristic checker.
- `awareness_quiz.py` — Interactive CLI phishing awareness quiz using harmless synthetic scenarios.
- `sample_scenarios.json` — Six synthetic training messages (three legitimate, three suspicious).
- `test_toolkit.py` — Unit tests using Python's built-in `unittest` framework.
- `requirements.txt` — Dependency notes (Python 3.9+ standard library only).

## Quick Start

Requires **Python 3.9 or newer**. No `pip install` steps are needed.

```bash
# 1. Run unit tests
python -m unittest test_toolkit.py

# 2. Launch the interactive awareness simulation quiz
python awareness_quiz.py

# 3. Run the email detector demo on synthetic examples
python email_detector.py --demo

# 4. Inspect a URL structure safely (no network requests are made)
python url_inspector.py "http://192.0.2.45/example-portal/verify-account"
```

## Detection Categories

Findings are grouped into three high-level defensive categories:

1. **Impersonation** — Sender/reply-to domain mismatches, lookalike domains, or suspicious link destinations.
2. **Social Engineering** — Artificial urgency cues or pressure to act immediately on account actions.
3. **Email Authentication Failure** — Missing or failed conceptual SPF, DKIM, or DMARC verification results.

## Extending the Toolkit

- Add new synthetic training messages to `sample_scenarios.json`.
- Add your organization's trusted reference domains inside `PROTECTED_DOMAINS` in `url_inspector.py` for local defensive lookalike checks.
- Integrate `analyze_email()` into automated email-gateway triage scripts or classroom labs.
