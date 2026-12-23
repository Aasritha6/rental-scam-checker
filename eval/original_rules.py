"""The wording rules as they were before the dataset existed, kept only so that
evaluate.py can compare them with the current ones."""
from __future__ import annotations

import re

RULES = [
    ("pay_before_visit", 35,
     r"(pay|transfer|send|deposit)[^.\n]{0,40}(before|without|prior to)[^.\n]{0,20}(visit|seeing|viewing)",
     "Asks for money before you've seen the flat."),
    ("token_hold", 25,
     r"(token|booking|blocking)\s*(amount|money|advance|fee)[^.\n]{0,40}(hold|block|reserve|book)",
     "Asks for a token amount to 'hold' the flat."),
    ("upi_upfront", 20,
     r"(upi|gpay|google pay|phonepe|paytm)[^.\n]{0,40}(advance|token|deposit|first)"
     r"|(advance|token|deposit)[^.\n]{0,40}(upi|gpay|google pay|phonepe|paytm)",
     "Wants an advance over UPI."),
    ("defence_transfer", 30,
     r"(army|military|defen[cs]e|navy|air ?force|crpf|bsf)[^.\n]{0,40}(officer|personnel|posted|transfer)",
     "Owner says they're a defence officer who's been transferred, a very common scam story."),
    ("keys_courier", 30,
     r"(key|keys)[^.\n]{0,30}(courier|parcel|send|deliver)",
     "Offers to courier the keys instead of meeting."),
    ("owner_abroad", 20,
     r"(owner|i am|i'm)[^.\n]{0,30}(abroad|out of (the )?country|in (the )?(us|usa|uk|dubai|canada))",
     "Owner claims to be abroad and can't show the flat."),
    ("urgency", 10,
     r"(\d+\s+(other\s+)?(people|families|tenants)[^.\n]{0,30}(interested|viewing|waiting)|first come first serve|today only|book (it )?now)",
     "Pressure to decide immediately."),
]


def original_risk(text: str) -> int:
    return min(100, sum(weight for _, weight, regex, _ in RULES if re.search(regex, text.lower())))
