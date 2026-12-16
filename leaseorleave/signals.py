"""Rule-based fraud signals. No network, no LLM, so every rule is testable.

Each signal has a weight. The risk score is the sum of the weights that fired,
capped at 100. Weights reflect how specific a signal is to scams: asking for a
deposit before a visit almost never happens with genuine listings, while a
slightly low rent happens all the time.
"""
from __future__ import annotations

import re
import statistics
from dataclasses import dataclass


@dataclass
class Signal:
    id: str
    weight: int
    message: str


# (id, weight, regex, message). Patterns come from common Indian rental-scam scripts.
PHRASE_RULES = [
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


def phrase_signals(text: str) -> list[Signal]:
    t = text.lower()
    return [Signal(rid, w, msg) for rid, w, rx, msg in PHRASE_RULES if re.search(rx, t)]


RUPEE_RX = re.compile(r"(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d+)?)\s*(k|thousand|l|lakh|lac)?", re.I)


def parse_rupees(text: str) -> list[float]:
    """'₹18,500', 'Rs 18k', 'INR 1.2 lakh' -> [18500.0, 18000.0, 120000.0]"""
    out = []
    for num, unit in RUPEE_RX.findall(text):
        value = float(num.replace(",", ""))
        unit = (unit or "").lower()
        if unit in ("k", "thousand"):
            value *= 1_000
        elif unit in ("l", "lakh", "lac"):
            value *= 100_000
        out.append(value)
    return out


def plausible_rents(values: list[float]) -> list[float]:
    # Drop deposits, sale prices and maintenance charges that show up in the same snippets.
    return [v for v in values if 2_000 <= v <= 500_000]


def rent_signal(stated: float | None, comparables: list[float]) -> Signal | None:
    """Flags a rent far below what similar listings in the same area ask.
    Needs at least 3 comparables; with fewer the median isn't meaningful."""
    comps = plausible_rents(comparables)
    if not stated or len(comps) < 3:
        return None
    median = statistics.median(comps)
    ratio = stated / median
    if ratio < 0.6:
        return Signal("rent_too_low", 30,
                      f"Rent ₹{stated:,.0f} is {100 * (1 - ratio):.0f}% below the area median of ₹{median:,.0f} "
                      f"from {len(comps)} similar listings. Too-good-to-be-true pricing is the usual bait.")
    if ratio < 0.75:
        return Signal("rent_low", 12,
                      f"Rent ₹{stated:,.0f} is {100 * (1 - ratio):.0f}% below the area median of ₹{median:,.0f}.")
    return None


def normalize_phone(raw: str | None) -> str | None:
    """Last 10 digits of an Indian number, or None."""
    if not raw:
        return None
    digits = re.sub(r"\D", "", raw)
    return digits[-10:] if len(digits) >= 10 else None


PHONE_RX = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")


def find_phones(text: str) -> list[str]:
    return [p for p in (normalize_phone(m) for m in PHONE_RX.findall(text)) if p]


COMPLAINT_RX = re.compile(r"\b(scam|scammer|fraud|fake|cheat(ed|ing)?|complaint|police|lost (my )?money)\b", re.I)


def complaint_signal(phone: str | None, pages: list[dict]) -> Signal | None:
    """pages: [{'url','title','snippet'}]. Fires only if the same snippet mentions
    the phone number AND scam words, not just one of them."""
    if not phone:
        return None
    hits = [p for p in pages
            if phone in (normalize_phone(x) for x in PHONE_RX.findall(p.get("snippet", "") + " " + p.get("title", "")))
            and COMPLAINT_RX.search(p.get("snippet", "") + " " + p.get("title", ""))]
    if hits:
        return Signal("phone_complaints", 40, f"This number appears next to scam/fraud complaints on {len(hits)} page(s).")
    return None


def reuse_signal(phone: str | None, listings: list[dict]) -> Signal | None:
    """Same number on many listings across different localities usually means a
    broker, sometimes a scammer cloning listings. Weak on its own."""
    if not phone:
        return None
    hits = [p for p in listings if phone in find_phones(p.get("snippet", "") + " " + p.get("title", ""))]
    if len(hits) >= 4:
        return Signal("phone_reused", 10, f"This number is on {len(hits)} different listings.")
    return None


def score(signals: list[Signal], checks_completed: int) -> tuple[int, str]:
    """Risk 0-100 and a verdict. With too little evidence the honest answer is
    'inconclusive', not 'low risk'."""
    total = min(100, sum(s.weight for s in signals))
    if total >= 50:
        return total, "HIGH_RISK"
    if total >= 20:
        return total, "MEDIUM_RISK"
    if checks_completed < 2:
        return total, "INCONCLUSIVE"
    return total, "LOW_RISK"


def clone_signal(own_phone: str | None, own_domain: str, pages: list[dict]) -> Signal | None:
    """pages: search results for a distinctive sentence from the listing's description.
    The same text on another site with a *different* phone number is the classic
    cloned-listing pattern: a real listing copied and reposted by someone else."""
    others = [p for p in pages if own_domain not in p.get("url", "")]
    if not others:
        return None
    other_phones = {ph for p in others for ph in find_phones(p.get("snippet", ""))}
    if own_phone and other_phones - {own_phone}:
        return Signal("cloned_listing", 35,
                      f"The same description appears on {len(others)} other page(s) with a different contact number.")
    return Signal("copied_text", 8, f"The same description appears on {len(others)} other page(s).")
