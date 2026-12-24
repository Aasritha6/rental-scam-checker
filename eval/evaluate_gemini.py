"""How well the message check does with Gemini reading the message too.

    GEMINI_API_KEY=... python eval/evaluate_gemini.py [test|indic_test|dev]

Makes one Gemini call per message and waits between calls, because free keys have a per-minute limit.
"""
from __future__ import annotations

import asyncio
import os
import sys

import httpx

from evaluate import FLAG_AT, current_risk, load, risk_with_model
from rental_scam_checker import llm
from rental_scam_checker.signals import RULE_WEIGHTS, phrase_signals


async def main(split: str) -> None:
    rows, failed, counts = load(split), 0, {"scam": 0, "genuine": 0}
    async with httpx.AsyncClient() as client:
        for row in rows:
            text = row["text"]
            try:
                found = {t["id"] for t in await llm.find_tactics(client, text, os.environ["GEMINI_API_KEY"])}
            except Exception as exc:  # noqa: BLE001 - report it and carry on
                print(f"{row['id']}: {exc}")
                failed, found = failed + 1, set()
            extra = found - {s.id for s in phrase_signals(text)}
            risk = current_risk(text) + sum(RULE_WEIGHTS[i] for i in extra) or risk_with_model(text)
            flagged = risk >= FLAG_AT
            counts[row["label"]] += flagged
            if flagged != (row["label"] == "scam"):
                print(f"wrong: {row['id']} {row['label']} risk={risk} {sorted(found)}")
            await asyncio.sleep(5)
    scams = sum(r["label"] == "scam" for r in rows)
    print(f"{split}: scams caught {counts['scam']}/{scams}, genuine flagged {counts['genuine']}/{len(rows) - scams}, "
          f"{failed} calls failed")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "test"))
