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
from urllib.parse import urlparse


@dataclass
class Signal:
    id: str
    weight: int
    message: str


# Building blocks for the rules. MONEY is an amount of 3+ digits, with or without "Rs".
MONEY = r"(?:rs|inr|₹)?\s*\d[\d,]{2,}"
PAY = rf"\b(?:pay|paid|paying|payment|transfer|deposit|send\b.{{0,20}}(?:money|advance|token|amount|rent|{MONEY}))\b"
# "visit after payment" is a scam line; "visit, and after that pay" or "after you like it, pay" is not.
AFTER_PAY = rf"\bafter\b(?! that\b| you\b(?! (?:have |make |the )*{PAY})).{{0,20}}{PAY}"
VISIT = r"\b(?:visit\w*|see|seeing|view\w*)\b"
# "Military Road" and "Defence Colony" are addresses, not people in the forces.
PLACE = r"(?:road|nagar|colony|area|cantonment|cantt|station|school|public school|hospital|layout|enclave)\b"
# A fee word, unless it is "no charge", "no extra charge" or "without any fee".
FEE = r"\b(?<!\bno )(?<!\bno extra )(?<!\bno additional )(?<!\bwithout any )(?:fee|charges?)\b"

# (id, weight, regex, message). Patterns come from common Indian rental-scam scripts.
# Each regex is tried on one lower-cased sentence at a time.
PHRASE_RULES = [
    ("pay_before_visit", 35,
     rf"{PAY}.{{0,60}}\b(before|without|prior to)\b.{{0,20}}{VISIT}"
     rf"|{VISIT}.{{0,30}}{AFTER_PAY}"
     r"|\bfirst\b.{0,10}\bpay\b.{0,60}\b(then|visit|address)\b"
     r"|\bpay\b.{0,50}\bfirst\b.{0,20}\bthen\b"
     r"|\bpehle\W+(\w+\W+){0,2}(advance|payment|paisa|token|pay)\b",
     "Asks for money before you've seen the flat."),
    ("token_hold", 25,
     r"\b(token|booking|blocking|holding)\b.{0,40}\b(hold|block|reserve)\b"
     rf"|{MONEY}.{{0,25}}\b(to|for)\s+(hold|block|reserv\w+)\b"
     rf"|\b(pay|send|transfer|deposit)\b.{{0,15}}{MONEY}.{{0,30}}\b(keep|hold|block|reserve)\b"
     rf"|\b(hold|block|book)\b.{{0,20}}{MONEY}\s+(bhej\w*|karo?|de do)\b"
     rf"|{MONEY}.{{0,20}}\b(bhej\w*|karo?|de do)\b.{{0,40}}\b(hold|block|book)\b",
     "Asks for a token amount to 'hold' the flat."),
    ("upi_upfront", 10,
     r"\b(upi|gpay|google pay|phonepe|paytm)\b.{0,40}\b(advance|token|deposit|first)\b"
     r"|\b(advance|token|deposit)\b.{0,40}\b(upi|gpay|google pay|phonepe|paytm)\b",
     "Wants a deposit or token over UPI. Common with genuine owners too, so it counts for little on its own."),
    ("defence_transfer", 30,
     rf"\b(army|military|defen[cs]e|navy|air ?force|crpf|bsf|cisf)\b(?! {PLACE})"
     r".{0,40}\b(posted(?! by (the )?(owner|broker|agent))|posting|transfer\w*)\b"
     r"|\barmy\b.{0,20}\b(merchant|account)\b",
     "Owner says they're in the forces and posted elsewhere, a very common scam story."),
    ("keys_courier", 30,
     r"\bkeys?\b.{0,40}\b(courier\w*|parcel\w*|deliver\w*)\b"
     r"|\b(courier|parcel|deliver)\b.{0,30}\bkeys?\b"
     r"|\bchaa?bh?i\b.{0,20}\bcourier\b",
     "Offers to courier the keys instead of meeting."),
    ("owner_abroad", 15,
     r"\b(owner|i am|i'm)\b.{0,30}\b(abroad|out of (the )?(country|india)|in (the )?(us|usa|uk|dubai|canada))\b"
     r"|\bmain\b.{0,20}\b(usa|uk|dubai|canada) (mein|me)\b",
     "Owner is said to be abroad."),
    ("cannot_show", 15,
     r"\b(can't|cannot|can not|unable to)\s+(come|show)\b"
     r"|\bnot in (the )?(city|town)\b|\bout of station\b|\bdikha nahi sakta\b",
     "Says they can't show the flat themselves."),
    ("gate_pass_fee", 35,
     rf"\b(gate|visitor|entry) ?pass\b.{{0,40}}({MONEY}|{FEE}|\b(paisa|pay)\b)"
     r"|\bpay\b.{0,30}\b(gate|visitor|entry) ?pass\b",
     "Asks you to pay for a gate or visitor pass."),
    ("visit_fee", 30,
     r"\b(visit|visiting|inspection|viewing|appointment)\s+(\w+\s+){0,2}(fee|charges?)\b",
     "Charges a fee just to see the flat."),
    ("qr_refund", 35,
     r"\b(scan|qr|pin)\b.{0,60}\b(refund|receive|credited)\b"
     r"|\b(refund|receive)\b.{0,60}\b(scan|qr|pin)\b",
     "Asks you to scan a QR code or enter a PIN to receive money. That always sends money out."),
    # Aimed at owners who advertise a flat: a "tenant" gets them to approve a payment.
    ("send_first_to_receive", 35,
     r"\b(send|pay|transfer)\b.{0,20}(\b(one|1) rupee\b|(₹|\brs\.?)\s?1\b(?![\d,]))"
     r"|\breverse (payment|transfer|mode)\b"
     r"|\b(click|open|approve|accept)\b.{0,40}\b(link|request)\b.{0,40}\b(receive|get|credited)\b",
     "Asks you to send money or approve a link to receive money. Receiving money never needs that."),
    ("pay_for_contact", 25,
     r"\bpay\b.{0,50}\bowner\b.{0,15}\bnumbers?\b",
     "Charges a fee to share the owner's number."),
    ("urgency", 10,
     r"\b\d+\s+(other\s+)?(people|families|tenants)\b.{0,30}\b(interested|viewing|waiting)\b"
     r"|\bfirst come first serve|\btoday only\b|\bbook (it )?now\b"
     r"|\b(pay|transfer|send)\b.{0,30}\b(today|now|immediately)\b",
     "Pressure to decide immediately."),
]

RULE_WEIGHTS = {rule_id: weight for rule_id, weight, _, _ in PHRASE_RULES}
RULE_MESSAGES = {rule_id: message for rule_id, _, _, message in PHRASE_RULES}

# "Do not pay ...", "never pay ...", "no gate pass fee". "Don't worry" is not a warning.
NEGATION_BEFORE = re.compile(r"\b(do not|don't|dont|never|nobody|no one)\b(?! worry)|\b(no|not)\s+(\w+\s+)?$")
# Hinglish puts it after: "token mat dena", "charge nahi hai".
NEGATION_AFTER = re.compile(r"\b(mat|nahi|nahin)\b")
# "Beware of ...", "it is a scam", but not "this is not a scam".
WARNING = re.compile(r"\bbeware\b|(?<!\bno )(?<!\bnot )(?<!\bnot a )\b(scam\w*|fraud\w*)\b")


def _sentences(text: str) -> list[str]:
    text = text.lower().replace("’", "'")
    text = re.sub(r"\brs\.", "rs ", text)  # the dot in "Rs. 5000" doesn't end a sentence
    return re.split(r"[.!?]+(?:\s|$)|\n", text)


def _is_negated(sentence: str, match: re.Match) -> bool:
    """Looks for a negation in the same comma-separated part of the sentence."""
    before = sentence[:match.start()].split(", ")[-1]
    after = sentence[match.end():].split(", ")[0]
    inside = match.group(0)
    return bool(NEGATION_BEFORE.search(before) or NEGATION_AFTER.search(after)
                or re.search(r"\bmat\b", inside))


def phrase_signals(text: str) -> list[Signal]:
    sentences = [s for s in _sentences(text) if not WARNING.search(s)]
    found = []
    for rule_id, weight, regex, message in PHRASE_RULES:
        matches = [(s, m) for s in sentences for m in re.finditer(regex, s)]
        if any(not _is_negated(s, m) for s, m in matches):
            found.append(Signal(rule_id, weight, message))
    return found


AMOUNT_RX = re.compile(
    r"(?:(?P<currency>₹|\brs\.?|\binr)\s*|(?<![\d,.]))(?P<number>\d+(?:,\d+)*(?:\.\d+)?)"
    r"(?:\s*(?P<unit>k|thousand|lakhs?|lacs?|l)\b)?", re.I)
UNITS = {"k": 1_000, "thousand": 1_000, "l": 100_000, "lakh": 100_000, "lakhs": 100_000, "lac": 100_000, "lacs": 100_000}
RENT_WORDS = r"\brent|\bkiraya|\bper month|\bmonthly|/month"
OTHER_WORDS = r"\b(?:deposit|advance|token|booking|hold|block|maintenance|brokerage|fee|charge|refund)"
LABEL_RX = re.compile(rf"(?P<rent>{RENT_WORDS})|(?P<other>{OTHER_WORDS})", re.I)


def _label(match: re.Match | None) -> str:
    return match.lastgroup if match else ""


def labelled_amounts(text: str) -> list[tuple[float, str]]:
    """Every rupee amount with what it is for: 'rent', 'other' (deposit, token...) or ''.

    The label is the nearest word before the amount in the same clause ("deposit Rs 50,000"),
    otherwise the first one after it ("Rs 50,000 deposit"). In "Rs 50,000 deposit and Rs 20,000 rent"
    the word "deposit" already belongs to the first amount, so the second one looks after itself first.
    """
    matches = list(AMOUNT_RX.finditer(text))
    out = []
    previous_end = 0
    label_taken = False  # the previous amount got its label from the words after it
    for i, m in enumerate(matches):
        next_start = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        before = re.split(r"[,.;\n]", text[previous_end:m.start()])[-1]
        after = re.split(r"[,.;\n]", text[m.end():next_start])[0]
        labels_before = list(LABEL_RX.finditer(before))
        label_before = _label(labels_before[-1]) if labels_before else ""
        label_after = _label(LABEL_RX.search(after))
        label = (label_after or label_before) if label_taken else (label_before or label_after)
        label_taken = bool(label_after) and (label_taken or not label_before)
        previous_end = m.end()

        unit = (m["unit"] or "").lower()
        digits = m["number"].replace(",", "")
        bare = not m["currency"] and unit in ("", "l")
        # "2BHK" or "302" is not money; "rent 22000" is.
        if bare and not (label == "rent" and 4 <= len(digits) <= 6):
            continue
        out.append((float(digits) * UNITS.get(unit, 1), label))
    return out


def parse_rupees(text: str) -> list[float]:
    """'₹18,500', 'Rs 18k', 'INR 1.2 lakh' -> [18500.0, 18000.0, 120000.0]"""
    return [value for value, _ in labelled_amounts(text)]


def plausible_rents(values: list[float]) -> list[float]:
    # Drop sale prices and small charges that show up in the same snippets.
    return [v for v in values if 2_000 <= v <= 500_000]


def rents_in(text: str) -> list[float]:
    """Amounts that could be a rent: labelled as rent if any are, otherwise the unlabelled ones."""
    amounts = labelled_amounts(text)
    rents = [value for value, label in amounts if label == "rent"]
    return plausible_rents(rents or [value for value, label in amounts if label == ""])


def stated_rent(text: str) -> float | None:
    rents = rents_in(text)
    return rents[0] if rents else None


MIN_COMPARABLES = 8


def cheap_end(comparables: list[float]) -> float | None:
    """The rent that only the cheapest tenth of the listings are below, or None with too few listings."""
    comps = plausible_rents(comparables)
    return statistics.quantiles(comps, n=10, method="inclusive")[0] if len(comps) >= MIN_COMPARABLES else None


def rent_signal(stated: float | None, comparables: list[float]) -> Signal | None:
    """Flags a rent far below even the cheap listings in the area.

    It isn't compared with the median: in one area, agents' flats can cost twice as much as
    owners' flats, so plenty of real rents are far below the median.
    """
    cheap = cheap_end(comparables)
    if not stated or cheap is None:
        return None
    if stated < 0.4 * cheap:
        return Signal("rent_too_low", 30,
                      f"Rent ₹{stated:,.0f} is less than 40% of what even the cheap listings here ask "
                      f"(about ₹{cheap:,.0f}). Too-good-to-be-true pricing is the usual bait.")
    if stated < 0.8 * cheap:
        return Signal("rent_low", 10,
                      f"Rent ₹{stated:,.0f} is below the cheap listings here (about ₹{cheap:,.0f}). "
                      "Some real flats are this cheap, so it counts for little on its own.")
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


INDIC_SCRIPT = re.compile(r"[\u0900-\u0DFF]{2,}")


def has_indic_script(text: str) -> bool:
    """Hindi, Telugu, Tamil and the other Indian scripts. The rules above can't read these."""
    return bool(INDIC_SCRIPT.search(text))


GONE_RX = re.compile(r"\b(page is gone|permanently removed|no longer (available|active)|(property|listing) "
                     r"(has been|was|is) (removed|deleted|expired|rented out))\b", re.I)


def is_gone(page_text: str) -> bool:
    """A short page saying the listing was taken down. A long page may say it about something else."""
    return len(page_text) < 3000 and bool(GONE_RX.search(page_text))


def pages_with_phone(phone: str, pages: list[dict]) -> list[dict]:
    return [p for p in pages if phone in find_phones(p.get("snippet", "") + " " + p.get("title", ""))]


def complaint_signal(phone: str | None, pages: list[dict]) -> Signal | None:
    """pages: [{'url','title','snippet'}]. Fires only if the same snippet mentions
    the phone number AND scam words, not just one of them."""
    if not phone:
        return None
    hits = [p for p in pages_with_phone(phone, pages)
            if COMPLAINT_RX.search(p.get("snippet", "") + " " + p.get("title", ""))]
    if hits:
        return Signal("phone_complaints", 40, f"This number appears next to scam/fraud complaints on {len(hits)} page(s).")
    return None


def reuse_signal(phone: str | None, listings: list[dict]) -> Signal | None:
    """Same number on many listings across different localities usually means a
    broker, sometimes a scammer cloning listings. Weak on its own."""
    if not phone:
        return None
    hits = pages_with_phone(phone, listings)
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


def _words(text: str) -> str:
    """Lower case, no punctuation, one space around every word."""
    return " " + " ".join(re.findall(r"\w+", text.lower())) + " "


def pages_with_sentence(sentence: str, pages: list[dict]) -> list[dict]:
    """Pages whose title or snippet has the first 8 words of the sentence. Search engines
    return loose matches too, and cut snippets short, so the whole sentence is too strict."""
    start = " " + " ".join(_words(sentence).split()[:8]) + " "
    return [p for p in pages if start in _words(p.get("title", "")) or start in _words(p.get("snippet", ""))]


def is_site_text(pages: list[dict]) -> bool:
    """The same sentence on several pages of one site was written by the site, not by a scammer."""
    sites = [urlparse(p.get("url", "")).netloc.removeprefix("www.") for p in pages]
    return any(sites.count(site) >= 2 for site in sites)


def clone_signal(own_phone: str | None, sentence: str, pages: list[dict]) -> Signal | None:
    """pages: search results for a distinctive sentence from the listing's description.
    The same text with a *different* phone number is the classic cloned-listing pattern: a real
    listing copied and reposted by someone else. Without another number it is probably just the
    same listing, or its owner posting it on a second site."""
    matches = pages_with_sentence(sentence, pages)
    if not own_phone or is_site_text(matches):
        return None
    others = [p for p in matches if set(find_phones(p.get("snippet", ""))) - {own_phone}]
    if others:
        return Signal("cloned_listing", 35,
                      f"The same description appears on {len(others)} other page(s) with a different contact number.")
    return None
