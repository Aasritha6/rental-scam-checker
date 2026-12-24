"""The verification pipeline, as an async generator of events so the UI and the
SSE endpoint can show each check the moment it finishes.

    async for event in verify("https://www.nobroker.in/property/..."):
        ...

Events:
    {"type": "input",   "data": {...}}                      what we understood
    {"type": "check",   "data": Check}                      one finished check
    {"type": "verdict", "data": {"verdict", "risk", "signals", "summary", "next_steps"}}
"""
from __future__ import annotations

import asyncio
import os
import re
from dataclasses import asdict, dataclass, field
from typing import AsyncIterator
from urllib.parse import urlparse

import httpx

from rental_scam_checker import classifier, llm, signals, sources
from rental_scam_checker.signals import Signal

# What a slow, broken or unreachable service can raise. ValueError covers a reply that isn't JSON.
FETCH_ERRORS = (sources.SourceError, httpx.HTTPError, ValueError)

PORTALS = ["99acres.com", "magicbricks.com", "nobroker.in", "housing.com", "squareyards.com"]


@dataclass(frozen=True)
class Keys:
    """The API keys for one run. An empty key switches that service off."""
    gemini: str = field(default="", repr=False)
    anakin: str = field(default="", repr=False)


def server_keys() -> Keys:
    return Keys(os.getenv("GEMINI_API_KEY", ""), os.getenv("ANAKIN_API_KEY", ""))


@dataclass
class Check:
    name: str
    status: str  # ok | flagged | no data | skipped
    detail: str
    links: list[dict] = field(default_factory=list)
    signals: list[dict] = field(default_factory=list)


@dataclass
class Listing:
    raw: str
    url: str | None = None
    domain: str = ""
    phone: str | None = None
    rent: float | None = None
    city: str | None = None
    locality: str | None = None
    bhk: str | None = None
    text: str = ""


def parse_input(raw: str) -> Listing:
    """Cheap regex pass; Gemini only fills gaps later if there's listing text."""
    url = re.search(r"https?://\S+", raw)
    phones = signals.find_phones(raw)
    bhk = re.search(r"\b(\d)\s*bhk\b", raw, re.I)
    return Listing(
        raw=raw,
        url=url.group(0) if url else None,
        domain=urlparse(url.group(0)).netloc.removeprefix("www.") if url else "",
        phone=phones[0] if phones else None,
        rent=signals.stated_rent(raw),
        bhk=f"{bhk.group(1)}BHK" if bhk else None,
        text=raw,
    )


def distinctive_sentence(text: str) -> str | None:
    """A longish sentence from the description, for an exact-phrase search."""
    candidates = [s.strip() for s in re.split(r"[.\n!]", text) if 50 <= len(s.strip()) <= 160]
    candidates = [s for s in candidates if not re.search(r"\d{5,}|₹|rs\.?\s*\d", s, re.I)]
    return max(candidates, key=len) if candidates else None


def has_message(text: str) -> bool:
    """False when the input is only a link or a phone number."""
    return sum(any(c.isalpha() for c in word) for word in without_links(text).split()) >= 5


def without_links(text: str) -> str:
    return re.sub(r"https?://\S+", " ", text)


def link(page: dict) -> dict:
    """A search result as a link. Square brackets in a title would break the Markdown link."""
    title = re.sub(r"\s+", " ", page["title"].replace("[", " ").replace("]", " ")).strip()
    return {"label": title[:60], "url": page["url"]}


def _reason(exc: Exception) -> str:
    return str(exc) if isinstance(exc, sources.SourceError) else type(exc).__name__


def _sig(found: list[Signal | None]) -> list[Signal]:
    return [s for s in found if s is not None]


async def verify(raw: str, keys: Keys | None = None, client: httpx.AsyncClient | None = None) -> AsyncIterator[dict]:
    """Without `keys`, the ones from the environment are used. Keys() runs only the wording check."""
    keys = server_keys() if keys is None else keys
    own_client = client is None
    client = client or httpx.AsyncClient(timeout=30)
    try:
        async for event in _verify(raw, keys, client):
            yield event
    finally:
        if own_client:
            await client.aclose()


async def _verify(raw: str, keys: Keys, client: httpx.AsyncClient) -> AsyncIterator[dict]:
    listing = parse_input(raw)
    fired: list[Signal] = []
    checks: list[Check] = []

    def record(check: Check, found: list[Signal]) -> dict:
        check.signals = [asdict(s) for s in found]
        if found and check.status == "ok":
            check.status = "flagged"
        fired.extend(found)
        checks.append(check)
        return {"type": "check", "data": asdict(check)}

    # 1. the listing page itself
    if listing.url:
        try:
            page = await sources.scrape(client, listing.url, keys.anakin)
            if signals.is_gone(page["markdown"]):
                raise sources.SourceError("this listing has been taken down")
            listing.text = f"{raw}\n{page['markdown'][:6000]}"
            j = page["json"]
            listing.phone = listing.phone or signals.normalize_phone(str(j.get("phone") or j.get("contactNumber") or "")) \
                or next(iter(signals.find_phones(page["markdown"])), None)
            listing.rent = listing.rent or signals.stated_rent(str(j.get("price") or j.get("rent") or ""))
            yield record(Check("Listing page", "ok", "Read the listing page.", [{"label": "listing", "url": listing.url}]), [])
        except FETCH_ERRORS as exc:
            yield record(Check("Listing page", "no data",
                               f"Couldn't load it ({_reason(exc)}). Pages behind a login often fail; that isn't a red flag by itself."), [])

    # 2. fill in rent / locality / city with Gemini if the regexes missed them
    if (listing.url or len(raw) > 80) and not (listing.rent and listing.locality):
        try:
            d = await llm.extract_details(client, listing.text, keys.gemini)
            listing.rent = listing.rent or d.get("rent")
            listing.city, listing.locality = d.get("city"), d.get("locality")
            listing.bhk = listing.bhk or d.get("bhk")
        except Exception:  # noqa: BLE001 - optional enrichment
            pass
    yield {"type": "input", "data": {k: v for k, v in asdict(listing).items() if k != "text"}}

    # 3. wording of the listing (and whatever the user pasted, e.g. a WhatsApp message)
    found = signals.phrase_signals(listing.text)
    if found:
        wording = Check("Listing wording", "ok", f"Matched {len(found)} known scam pattern(s).")
    elif has_message(listing.text) and signals.has_indic_script(raw):
        wording = Check("Listing wording", "no data",
                        "The fixed rules only read English and Hindi in English letters. The checks below read this message.")
    elif has_message(listing.text):
        wording = Check("Listing wording", "ok", "No known scam phrases.")
    else:
        wording = Check("Listing wording", "no data", "No message text to check.")
    yield record(wording, found)

    # Two more readings of the same message. Gemini runs with a key; the small model always runs.
    if has_message(listing.text) and keys.gemini:
        check, extra = await _gemini_check(client, keys.gemini, listing.text, {s.id for s in found})
        yield record(check, extra)
        found = found + extra
    if has_message(raw):  # trained on messages, not on whole web pages
        yield record(*_model_check(without_links(raw), bool(found)))

    # 4-7. web checks, run concurrently and reported as each finishes
    tasks = []
    area = " ".join(x for x in (listing.bhk, listing.locality, listing.city) if x)
    if listing.rent and (listing.locality or listing.city):  # "2BHK" alone would compare against all of India
        tasks.append(_rent_check(client, keys.anakin, listing, area))
    if listing.phone:
        tasks.append(_complaint_check(client, keys.anakin, listing))
        tasks.append(_reuse_check(client, keys.anakin, listing))
    sentence = distinctive_sentence(listing.text)
    if sentence:
        tasks.append(_clone_check(client, keys.anakin, listing, sentence))
    if listing.phone:
        caller_id = Check("Caller ID", "skipped",
                          "Look the number up on Truecaller yourself; we don't scrape it.",
                          [{"label": "Truecaller", "url": f"https://www.truecaller.com/search/in/{listing.phone}"}])
        yield record(caller_id, [])

    for coro in asyncio.as_completed(tasks):
        check, found = await coro
        yield record(check, found)

    # 8. score from rules, explanation from the LLM
    # Loading the page only supplies text for the other checks, so it isn't evidence itself.
    # The three readings of the message are one piece of evidence between them.
    done = {c.name for c in checks if c.status in ("ok", "flagged")} - {"Listing page"}
    completed = len(done - MESSAGE_CHECKS) + bool(done & MESSAGE_CHECKS)
    risk, verdict = signals.score(fired, completed)
    result = {"verdict": verdict, "risk": risk, "signals": [asdict(s) for s in fired], "summary": "", "next_steps": []}
    if keys.gemini:
        try:
            result.update(await llm.explain(client, verdict, risk, result["signals"],
                                            [{"name": c.name, "status": c.status, "detail": c.detail} for c in checks],
                                            keys.gemini))
        except Exception as exc:  # noqa: BLE001 - verdict stands without the prose
            result["summary"] = f"(No explanation: {exc})"
    yield {"type": "verdict", "data": result}


MESSAGE_CHECKS = {"Listing wording", "Message read by Gemini", "Trained model"}


async def _gemini_check(client, key, text: str, already_found: set[str]):
    name = "Message read by Gemini"
    try:
        tactics = await llm.find_tactics(client, text, key)
    except Exception as exc:  # noqa: BLE001 - the other checks stand without it
        return Check(name, "no data", f"This check didn't finish ({exc or type(exc).__name__})."), []
    found = [Signal(t["id"], signals.RULE_WEIGHTS[t["id"]], f"{signals.RULE_MESSAGES[t['id']]} (\"{t['quote']}\")")
             for t in tactics if t["id"] not in already_found]
    if found:
        return Check(name, "ok", f"Found {len(found)} scam pattern(s) the fixed rules missed."), found
    return Check(name, "ok", "Agrees with the fixed rules." if tactics else "Found no scam pattern."), []


def _model_check(message: str, already_flagged: bool):
    name = "Trained model"
    if not classifier.is_scam(message):
        return Check(name, "ok", "Doesn't read like the scam messages it was trained on."), []
    if already_flagged:  # the same message must not be counted twice
        return Check(name, "ok", "Also reads this as a scam message."), []
    return Check(name, "ok", "Reads like a scam message."), [
        Signal("model_scam", 20, "The wording is close to known scam messages, though no single phrase gives it away.")]


async def _run(name: str, coro, on_result):
    try:
        pages = await coro
    except FETCH_ERRORS as exc:
        return Check(name, "no data", f"This check didn't finish ({_reason(exc)})."), []
    return on_result(pages)


async def _rent_check(client, key, listing: Listing, area: str):
    q = f"{area} flat for rent " + " OR ".join(f"site:{p}" for p in PORTALS)

    def done(pages):
        comps = [r for p in pages for r in signals.rents_in(p["snippet"] + "\n" + p["title"])]
        sig = signals.rent_signal(listing.rent, comps)
        comps = signals.plausible_rents(comps)
        enough = len(comps) >= signals.MIN_COMPARABLES
        detail = (f"Compared ₹{listing.rent:,.0f} with {len(comps)} rents found for {area}, "
                  f"from ₹{min(comps):,.0f} to ₹{max(comps):,.0f}."
                  if enough else f"Found only {len(comps)} comparable rent(s) for {area}; not enough to judge.")
        return Check("Rent vs. the area", "ok" if enough else "no data", detail, [link(p) for p in pages[:3]]), _sig([sig])

    return await _run("Rent vs. the area", sources.search(client, q, key), done)


async def _complaint_check(client, key, listing: Listing):
    def done(pages):
        sig = signals.complaint_signal(listing.phone, pages)
        if not signals.pages_with_phone(listing.phone, pages):
            return Check("Complaints about the number", "no data", "The search found no page with this number."), []
        detail = sig.message if sig else "No complaints found next to this number."
        return Check("Complaints about the number", "ok", detail,
                     [link(p) for p in pages[:3]] if sig else []), _sig([sig])

    return await _run("Complaints about the number",
                      sources.search(client, f'"{listing.phone}" scam OR fraud OR cheated OR complaint', key), done)


async def _reuse_check(client, key, listing: Listing):
    def done(pages):
        sig = signals.reuse_signal(listing.phone, pages)
        if not signals.pages_with_phone(listing.phone, pages):
            return Check("Number on other listings", "no data", "The search found no page with this number."), []
        return Check("Number on other listings", "ok", sig.message if sig else "Not seen on many other listings."), _sig([sig])

    return await _run("Number on other listings", sources.search(client, f'"{listing.phone}" flat rent', key), done)


async def _clone_check(client, key, listing: Listing, sentence: str):
    def done(pages):
        pages = [p for p in signals.pages_with_sentence(sentence, pages) if p.get("url") != listing.url]
        if not pages:
            return Check("Copied description", "no data", "The search found no page with this description."), []
        if signals.is_site_text(pages):
            return Check("Copied description", "no data", "The website wrote this text itself, so it proves nothing."), []
        sig = signals.clone_signal(listing.phone, sentence, pages)
        return Check("Copied description", "ok", sig.message if sig else "Not found with a different contact number.",
                     [link(p) for p in pages[:3]] if sig else []), _sig([sig])

    return await _run("Copied description", sources.search(client, f'"{sentence}"', key), done)
