import asyncio

import pytest

from rental_scam_checker import pipeline, signals, sources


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


SENTENCE = "Sunny 2BHK facing the park with a big balcony and covered parking"


def test_cloned_listing_with_different_number():
    pages = [{"url": "https://olx.in/x", "title": "Flat",
              "snippet": "SUNNY 2BHK, facing the park with a big balcony... call 9123456780"}]  # cut short
    assert signals.clone_signal("9876543210", "nobroker.in", SENTENCE, pages).id == "cloned_listing"
    assert signals.clone_signal("9876543210", "nobroker.in", SENTENCE, []) is None


def test_unrelated_page_is_not_a_clone():
    pages = [{"url": "https://dentist.example", "title": "Dentist", "snippet": "Book a check-up, call 9123456780"}]
    assert signals.clone_signal("9876543210", "nobroker.in", SENTENCE, pages) is None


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
    async def fake_search(client, query, key, limit=8):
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
    async def fake_extract(client, text, key):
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


# -- wording: genuine messages that mention scam words -----------------------------
@pytest.mark.parametrize("text", [
    "Do not transfer any money before visiting the flat.",
    "Never pay a token amount to hold a flat you have not seen.",
    "There is no gate pass fee and no visit charge.",
    "Flat dekhe bina token mat dena, bahut scam ho raha hai.",
    "My father is a retired army officer, he will show you the flat.",
    "The monkey park is close by, we deliver tiffin.",  # 'key' must be a whole word
    "Please send me a message before visiting.",  # 'send' alone is not about money
    "I am free on Sunday, call us any time.",  # 'us' is not the US
    "See the flat first, and after that pay the deposit.",
    "Visit the flat and after you like it pay the token.",
])
def test_genuine_wording_is_not_flagged(text):
    assert signals.phrase_signals(text) == []


@pytest.mark.parametrize("text,rule", [
    ("Gate pass fee is Rs 2,500, fully refundable.", "gate_pass_fee"),
    ("Visit charge is Rs 500, pay on PhonePe.", "visit_fee"),
    ("Scan this QR code to get your refund.", "qr_refund"),
    ("Rs. 5000 to hold the flat for you.", "token_hold"),
    ("Flat hold karne ke liye 5000 bhej do.", "token_hold"),
    ("Pehle advance bhejo, uske baad flat dikhaunga.", "pay_before_visit"),
    ("Gate pass ke liye 2500 dena hoga.", "gate_pass_fee"),
    ("You can visit after you pay the deposit.", "pay_before_visit"),
    ("Visit is possible only after you make the payment.", "pay_before_visit"),
])
def test_scam_wording_is_flagged(text, rule):
    assert rule in ids(signals.phrase_signals(text))


def test_warning_does_not_hide_a_later_request():
    text = "Do not pay any other broker. Pay me the advance before visiting."
    assert "pay_before_visit" in ids(signals.phrase_signals(text))


# -- rent parser ---------------------------------------------------------------------
@pytest.mark.parametrize("text,expected", [
    ("Rs 18,000 located near metro", [18000]),
    ("Rs , ok", []),
    ("18k rent", [18000]),
    ("rent 45k, deposit 2 lakh", [45000, 200000]),
    ("deposit Rs 1.5L", [150000]),
    ("Rs.5000", [5000]),
    ("302, 2BHK, call 9876543210", []),
])
def test_parse_rupees_edge_cases(text, expected):
    assert signals.parse_rupees(text) == expected


@pytest.mark.parametrize("text,expected", [
    ("deposit Rs 1,50,000, rent Rs 30,000", 30000),
    ("Rs 30,000 rent, Rs 1,50,000 deposit", 30000),
    ("18k rent", 18000),
    ("Rent: 22000, deposit 44000", 22000),
    ("2BHK in Baner Rs 26,000", 26000),
    ("deposit Rs 50,000 only", None),
    ("Pay token of Rs 5000 now", None),
    ("Rent 24000 + maintenance 2500", 24000),
    ("Rs 1,50,000 deposit and Rs 30,000 rent", 30000),
    ("2BHK Rs 26,000 deposit Rs 1,00,000", None),  # unclear, so don't guess the deposit
    ("2BHK Koramangala Rs 9000, pay token on GPay to hold", 9000),
    ("current tenant paid Rs 40,000 deposit, new rent 21000", 21000),
])
def test_stated_rent(text, expected):
    assert signals.stated_rent(text) == expected


# -- false alarms: place names and free gate passes ------------------------------
@pytest.mark.parametrize("text", [
    "Military Road, posted by owner, 2BHK",
    "2BHK on Army Road, owner transferred to Delhi so the flat is vacant",
    "1BHK in Defence Colony, posted by broker",
    "Suits army families, posted by owner",
])
def test_military_place_name_is_not_a_forces_story(text):
    assert "defence_transfer" not in ids(signals.phrase_signals(text))


@pytest.mark.parametrize("text", [
    "I live on Army Road and I am in the navy, posted to Kochi",
    "Military officer here, posted by my unit to Jammu",
    "Flat in Defence Colony. I am in the army and got transferred last week",
])
def test_forces_story_is_still_caught(text):
    assert "defence_transfer" in ids(signals.phrase_signals(text))


@pytest.mark.parametrize("text", [
    "Please carry ID for the society gate pass, no charge",
    "Gate pass is made at security, no extra charges",
    "Visitor pass at the gate without any fee",
])
def test_free_gate_pass_is_not_flagged(text):
    assert "gate_pass_fee" not in ids(signals.phrase_signals(text))


@pytest.mark.parametrize("text", [
    "Gate pass charge is compulsory, no extra charge later",
    "Gate pass needed, no entry without fee",
    "Gate pass, no charge for family but 500 for you",
])
def test_paid_gate_pass_is_still_caught(text):
    assert "gate_pass_fee" in ids(signals.phrase_signals(text))
