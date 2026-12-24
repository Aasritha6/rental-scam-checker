"""Precision and recall of the wording rules on the labelled messages.

    python eval/evaluate.py            # table for all sets
    python eval/evaluate.py --errors   # also list the mistakes on the dev set

The wording rules and the trained model are measured: no network, no LLM. A message counts as
flagged when its risk is 20 or more, which is where the verdict becomes MEDIUM_RISK.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

from rental_scam_checker.signals import phrase_signals  # noqa: E402
from rental_scam_checker import classifier  # noqa: E402
from original_rules import original_risk  # noqa: E402

FLAG_AT = 20


def current_risk(text: str) -> int:
    return min(100, sum(s.weight for s in phrase_signals(text)))


def risk_with_model(text: str) -> int:
    """As in the app: the model adds 20 when the rules found nothing."""
    return current_risk(text) or (20 if classifier.is_scam(text) else 0)


def load(split: str) -> list[dict]:
    with open(HERE / f"{split}.csv", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def measure(rows: list[dict], risk) -> dict:
    caught = missed = false_alarms = 0
    for row in rows:
        flagged = risk(row["text"]) >= FLAG_AT
        if row["label"] == "scam":
            caught += flagged
            missed += not flagged
        else:
            false_alarms += flagged
    flagged_total = caught + false_alarms
    return {
        "precision": caught / flagged_total if flagged_total else 0.0,
        "recall": caught / (caught + missed),
        "caught": caught,
        "scams": caught + missed,
        "false_alarms": false_alarms,
        "genuine": len(rows) - caught - missed,
    }


def main() -> None:
    print("| set | rules | precision | recall | scams caught | genuine flagged |")
    print("|-----|-------|----------:|-------:|-------------:|----------------:|")
    for split in ("dev", "test", "indic_test"):
        for name, risk in (("original", original_risk), ("current", current_risk), ("current + model", risk_with_model)):
            m = measure(load(split), risk)
            print(f"| {split} | {name} | {m['precision']:.2f} | {m['recall']:.2f} "
                  f"| {m['caught']}/{m['scams']} | {m['false_alarms']}/{m['genuine']} |")

    if "--errors" in sys.argv:  # dev only: the test set must not guide the rules
        print("\nMistakes on the dev set:")
        for row in load("dev"):
            risk = current_risk(row["text"])
            if (risk >= FLAG_AT) != (row["label"] == "scam"):
                print(f"{row['id']} {row['label']} risk={risk}: {row['text']}")


if __name__ == "__main__":
    main()
