"""How often the rent check flags flats that are really advertised.

    python eval/evaluate_rents.py

data/listing_rents.csv has the 2BHK rents shown on the first page of two sites, for four areas.
Each rent is compared with the other rents on its own site and with those on the other site. The
listings are assumed to be genuine. Koramangala was used to design the rule, the rest were not.
"""
from __future__ import annotations

import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rental_scam_checker.signals import rent_signal  # noqa: E402


def old_weight(rent: float, others: list[float]) -> int:
    """The first version: compare with the median."""
    ratio = rent / statistics.median(others)
    return 30 if ratio < 0.6 else 12 if ratio < 0.75 else 0


def new_weight(rent: float, others: list[float]) -> int:
    found = rent_signal(rent, others)
    return found.weight if found else 0


def main() -> None:
    rents = defaultdict(lambda: defaultdict(list))
    with open(ROOT / "data" / "listing_rents.csv", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            rents[(row["split"], row["area"])][row["site"]].append(float(row["rent"]))

    print("| area | set | comparisons | old rule: medium risk | new rule: medium risk | new rule: small note |")
    print("|------|-----|------------:|----------------------:|----------------------:|---------------------:|")
    for (split, area), sites in rents.items():
        pairs = []
        for site, values in sites.items():
            for i, rent in enumerate(values):
                pairs.append((rent, values[:i] + values[i + 1:]))
                pairs += [(rent, other) for name, other in sites.items() if name != site]
        old = [old_weight(*p) for p in pairs]
        new = [new_weight(*p) for p in pairs]
        print(f"| {area} | {split} | {len(pairs)} | {sum(w >= 20 for w in old)} "
              f"| {sum(w >= 20 for w in new)} | {sum(0 < w < 20 for w in new)} |")


if __name__ == "__main__":
    main()
