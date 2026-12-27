"""Interactive CLI phishing awareness quiz using harmless synthetic scenarios.

Does not send emails, host web pages, or open external links.
Run with: python awareness_quiz.py
"""

from __future__ import annotations

import json
from pathlib import Path

SCENARIO_FILE = Path(__file__).with_name("sample_scenarios.json")


def load_scenarios(path: Path = SCENARIO_FILE) -> list[dict]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, list) or not data:
        raise ValueError("sample_scenarios.json must contain a non-empty list.")
    return data


def run_quiz() -> None:
    scenarios = load_scenarios()
    correct_count = 0

    print("PhishGuard Lab — Awareness Simulation Quiz")
    print("=" * 46)
    print("Classify each synthetic email as Legitimate (L) or Phishing (P).\n")

    for index, item in enumerate(scenarios, start=1):
        print(f"Scenario {index}/{len(scenarios)}: {item['title']}")
        print(f"  From:     {item['display_name']} <{item['sender']}>")
        print(f"  Reply-To: {item['reply_to']}")
        print(f"  Subject:  {item['subject']}")
        print(
            f"  Auth:     SPF={item['spf'].upper()} | "
            f"DKIM={item['dkim'].upper()} | DMARC={item['dmarc'].upper()}"
        )
        print(f"  Link:     {item['link_label']} -> {item['link_url']}")
        print("\n" + item["body"] + "\n")

        while True:
            answer = input("Your classification [L = Legitimate, P = Phishing, Q = Quit]: ").strip().lower()
            if answer in ("l", "p", "q"):
                break
            print("Please enter L, P, or Q.")

        if answer == "q":
            print("\nQuiz ended early.")
            return

        guessed_phishing = answer == "p"
        actual_phishing = bool(item["is_phishing"])
        if guessed_phishing == actual_phishing:
            correct_count += 1
            print("\nResult: CORRECT")
        else:
            expected_label = "Phishing / Suspicious" if actual_phishing else "Legitimate"
            print(f"\nResult: INCORRECT (Expected: {expected_label})")

        print(f"Category: {item['category']}")
        for cue in item["key_cues"]:
            print(f"  - {cue}")
        print(f"Tip: {item['defensive_tip']}")
        print("-" * 46 + "\n")

    accuracy = (correct_count / len(scenarios)) * 100
    print(f"Completed: {correct_count}/{len(scenarios)} correct ({accuracy:.0f}% accuracy).")


if __name__ == "__main__":
    run_quiz()
