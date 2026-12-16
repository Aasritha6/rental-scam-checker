import asyncio

import pytest

from leaseorleave import pipeline, signals, sources


def ids(sigs):
    return {s.id for s in sigs}


# -- wording -------------------------------------------------------------------
def test_classic_army_officer_script():
    msg = ("I am an Army officer, recently transferred to Pune. Keys will be sent by courier. "
           "Please pay 10000 token amount to hold the flat. 5 other families are interested.")
    assert ids(signals.phrase_signals(msg)) == {"defence_transfer", "keys_courier", "token_hold", "urgency"}


def test_normal_listing_has_no_phrase_signals():
    msg = ("Spacious 2BHK, semi-furnished, near metro. Owner will show the flat on weekends. "
           "Deposit two months' rent at agreement signing.")
    assert signals.phrase_signals(msg) == []


def test_pay_before_visit():
    assert "pay_before_visit" in ids(signals.phrase_signals("Transfer the advance before visiting, slots are limited"))


# -- rent ------------------------------------------------------------------------
@pytest.mark.parametrize("text,expected", [
    ("Rent ₹18,500 per month", [18500]),
    ("rs 18k", [18000]),
    ("INR 1.2 lakh", [120000]),
    ("Rs. 25000 and deposit Rs 1,00,000", [25000, 100000]),
])
def test_parse_rupees(text, expected):
    assert signals.parse_rupees(text) == expected


def test_rent_far_below_median_is_flagged():
    s = signals.rent_signal(9000, [24000, 26000, 25000, 28000, 400])
    assert s.id == "rent_too_low" and "65%" in s.message  # median of 4 valid rents is 25,500


def test_rent_needs_enough_comparables():
    assert signals.rent_signal(9000, [25000, 26000]) is None


def test_normal_rent_not_flagged():
    assert signals.rent_signal(24000, [24000, 26000, 25000]) is None


# -- phone -----------------------------------------------------------------------
def test_phone_normalisation():
    assert signals.normalize_phone("+91 98765-43210") == "9876543210"
    assert signals.find_phones("call +91 98765 43210 or 08012345678") == ["9876543210"]


def test_complaint_needs_number_and_scam_words_together():
    pages = [
        {"title": "Beware", "snippet": "This guy 9876543210 is a scammer, took my token money"},
        {"title": "Listing", "snippet": "Call 9876543210 for 2BHK"},
        {"title": "Fraud alert", "snippet": "Fraud in Pune rentals, different number 9123456780"},
    ]
    s = signals.complaint_signal("9876543210", pages)
    assert s and "1 page" in s.message


def test_cloned_listing_with_different_number():
    pages = [{"url": "https://olx.in/x", "snippet": "Sunny 2BHK facing park... call 9123456780"}]
    assert signals.clone_signal("9876543210", "nobroker.in", pages).id == "cloned_listing"
    assert signals.clone_signal("9876543210", "nobroker.in", []) is None


# -- verdict ---------------------------------------------------------------------
def test_score_tiers():
    sig = lambda w: signals.Signal("x", w, "")
    assert signals.score([sig(35), sig(30)], 3) == (65, "HIGH_RISK")
    assert signals.score([sig(25)], 3) == (25, "MEDIUM_RISK")
    assert signals.score([], 3) == (0, "LOW_RISK")
    assert signals.score([], 1) == (0, "INCONCLUSIVE")
    assert signals.score([sig(80), sig(80)], 3)[0] == 100


# -- pipeline with fake network ----------------------------------------------------
def test_pipeline_end_to_end_without_network(monkeypatch):
    async def fake_search(client, query, limit=8):
        if "scam" in query:
            return [{"url": "https://forum.example/t/1", "title": "Rental fraud",
                     "snippet": "9876543210 cheated me of 5000 token"}]
        if "site:" in query:
            return [{"url": f"https://99acres.com/{i}", "title": "2BHK Koramangala", "snippet": f"Rent ₹{r}"}
                    for i, r in enumerate([24000, 27000, 25500, 26000])]
        return []

    async def no_llm(*a, **k):
        raise RuntimeError("no key in tests")

    monkeypatch.setattr(sources, "search", fake_search)
    async def fake_extract(client, text):
        return {"rent": 9000, "city": "Bengaluru", "locality": "Koramangala", "bhk": "2BHK"}

    monkeypatch.setattr(pipeline.llm, "extract_details", fake_extract)
    monkeypatch.setattr(pipeline.llm, "explain", no_llm)

    msg = ("2BHK in Koramangala for Rs 9,000. I am an army officer posted to Jammu, keys will be sent by "
           "courier. Pay token amount on GPay to hold the flat. Call 9876543210")

    listing = pipeline.parse_input(msg)
    assert listing.rent == 9000 and listing.phone == "9876543210" and listing.bhk == "2BHK"

    async def collect():
        return [e async for e in pipeline.verify(msg)]

    events = asyncio.run(collect())
    verdict = events[-1]["data"]
    fired = {s["id"] for s in verdict["signals"]}
    assert {"defence_transfer", "keys_courier", "token_hold", "upi_upfront", "phone_complaints", "rent_too_low"} <= fired
    assert verdict["verdict"] == "HIGH_RISK" and verdict["risk"] == 100
