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


# 2BHK rents shown on two sites for the same area (Koramangala, 24 Dec 2026).
OWNERS = [40000, 35000, 17000, 36000, 18000, 26000, 42000, 54000, 70000, 20000, 25000, 30000, 28000, 17000, 40000, 20000]
AGENTS = [60000, 65000, 85000, 26000, 45000, 75000, 110000, 37500, 46000, 45000, 48000, 75000, 20000, 40000, 95000,
          75000, 100000, 49000, 60000, 80000, 82000, 75000, 75000, 50000, 35000]


def test_rent_far_below_even_the_cheap_listings_is_flagged():
    assert signals.rent_signal(9000, AGENTS).id == "rent_too_low"
    assert signals.rent_signal(6500, OWNERS).id == "rent_too_low"


def test_real_cheap_flats_are_not_flagged_by_rent_alone():
    for rent in OWNERS + AGENTS:
        for comparables in (OWNERS, AGENTS):
            found = signals.rent_signal(rent, comparables)
            assert signals.score([found] if found else [], 2)[1] == "LOW_RISK"


def test_rent_needs_enough_comparables():
    assert signals.rent_signal(9000, [25000] * 7) is None
    assert signals.rent_signal(9000, [25000] * 7 + [400]) is None  # 400 can't be a rent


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
    assert signals.clone_signal("9876543210", SENTENCE, pages).id == "cloned_listing"
    assert signals.clone_signal("9876543210", SENTENCE, []) is None


def test_unrelated_page_is_not_a_clone():
    pages = [{"url": "https://dentist.example", "title": "Dentist", "snippet": "Book a check-up, call 9123456780"}]
    assert signals.clone_signal("9876543210", SENTENCE, pages) is None


def test_same_text_without_another_number_is_not_a_clone():
    pages = [{"url": "https://olx.in/x", "title": "Flat", "snippet": SENTENCE}]
    assert signals.clone_signal("9876543210", SENTENCE, pages) is None


def test_text_written_by_the_site_is_not_a_clone():
    pages = [{"url": f"https://www.nobroker.in/{n}", "title": "", "snippet": f"{SENTENCE} call 912345678{n}"} for n in (0, 1)]
    assert signals.is_site_text(pages)
    assert signals.clone_signal("9876543210", SENTENCE, pages) is None


def test_scams_aimed_at_owners():
    ids = lambda text: {s.id for s in signals.phrase_signals(text)}
    assert "send_first_to_receive" in ids("First you send 1 rupee, then we transfer the full deposit")
    assert "send_first_to_receive" in ids("Click this link to receive your advance")
    assert "send_first_to_receive" in ids("Army payments work in reverse mode")
    assert "send_first_to_receive" not in ids("Send Rs 1,500 for maintenance")
    assert "send_first_to_receive" not in ids("Send Rs 15000 rent by the 5th")
    assert "send_first_to_receive" not in ids("Open the link to see photos of the flat")


def test_removed_listing_page():
    assert signals.is_gone("This page is gone. It has been permanently removed.")
    assert not signals.is_gone("2BHK for rent, available from January")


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
                    for i, r in enumerate([24000, 27000, 25500, 26000, 31000, 28000, 35000, 40000])]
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
